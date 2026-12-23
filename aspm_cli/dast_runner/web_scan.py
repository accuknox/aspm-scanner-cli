"""Web application scan: spider, browser spider, passive and (by profile) active scan, optionally as a logged-in user."""
import base64
import json
import os
import re
import sys
from urllib.parse import urlparse

import requests
import yaml

from .base_module import ModuleException, StatusCode
from .common import OUTPUT_DIR, WORK_DIR, finish_report, is_regex, normal_url, origin, run_engine, scope_regexes
from .zest import ZestLogin

PROFILES = {
    "baseline": {
        "spider": {"maxDuration": 10, "maxChildren": 50, "maxDepth": 5},
        "ajax": {"maxCrawlDepth": 10, "maxDuration": 10, "numberOfBrowsers": 4},
        "active": None,
    },
    "standard": {
        "spider": {"maxDuration": 10, "maxChildren": 30, "maxDepth": 5},
        "ajax": {"maxCrawlDepth": 5, "maxDuration": 10, "numberOfBrowsers": 4},
        "active": {"maxScanDurationInMins": 20, "policy": "Dev CICD", "maxRuleDurationInMins": 0},
    },
    "full": {
        "spider": {"maxDuration": 10, "maxChildren": 30, "maxDepth": 5},
        "ajax": {"maxCrawlDepth": 5, "maxDuration": 10, "numberOfBrowsers": 5},
        "active": {"maxScanDurationInMins": 30, "policy": "Default Policy", "maxRuleDurationInMins": 5},
    },
    "extended": {
        "spider": {"maxDuration": 10, "maxChildren": 50, "maxDepth": 5},
        "ajax": {"maxCrawlDepth": 10, "maxDuration": 10, "numberOfBrowsers": 4},
        "active": {"maxScanDurationInMins": 60, "policy": "Dev Standard", "maxRuleDurationInMins": 0},
    },
    "comprehensive": {
        "spider": {"maxDuration": 20, "maxChildren": 50, "maxDepth": 5},
        "ajax": {"maxCrawlDepth": 10, "maxDuration": 20, "numberOfBrowsers": 4},
        "active": {"maxScanDurationInMins": 100, "policy": "Dev Full", "maxRuleDurationInMins": 0},
    },
}
STATIC_FILES = [
    r".*\.(jpe?g|png|gif|bmp|ico|svg|webp|tiff?)$",
    r".*\.(pdf|ps|eps|ai|docx?|xlsx?|pptx?)$",
    r".*\.(mp[34]|m4[av]|wav|midi?|ogg|webm|flv|mov)$",
    r".*\.(zip|rar|7z|tar|gz|bz2)$",
    r".*\.(css|map)$",
    r".*\.(ttf|eot|woff2?)$",
]
# An app on a domain like example.ai must not look like a file.
STATIC_FILES = [f"https?://[^/]+/{pattern}" for pattern in STATIC_FILES]
LOGOUT_URLS = [
    r"(?i)https?://[^/]+/[^?#]*(log[-_]?(out|off)|sign[-_]?out)([^a-z].*)?",  # not /catalog-offers or /blog-outline
    r"(?i)https?://[^/]+/[^?#]*[?#](.*[^a-z_])?(log[-_]?(out|off)|sign[-_]?out)([^a-z_].*)?",  # ?action=logout
]
# The scanner only types a TOTP code where a step tells it to; these are the usual one-time-code fields.
_TOTP_NAMES = " or ".join(
    f"contains(translate(concat(@name,' ',@id,' ',@placeholder,' ',@aria-label),"
    f"'ABCDEFGHIJKLMNOPQRSTUVWXYZ','abcdefghijklmnopqrstuvwxyz'),'{word}')"
    for word in ("otp", "mfa", "2fa", "code", "authenticator")
)
TOTP_FIELD = f"(//input[not(@type='hidden') and (@autocomplete='one-time-code' or {_TOTP_NAMES})])[1]"
TOTP_STEPS = [
    {"description": "Log in", "type": "AUTO_STEPS"},
    {"description": "Enter TOTP code", "type": "TOTP_FIELD", "xpath": TOTP_FIELD, "timeout": 30000},
    {"description": "Submit TOTP code", "type": "RETURN", "xpath": TOTP_FIELD, "timeout": 2000},
]
_SHARED_SUFFIX = re.compile(r"(co|com|org|net|gov|ac|edu)\.[a-z]{2}")  # example.co.uk has no siblings under co.uk
# shortcut: the usual hosting domains only; use the public suffix list when a customer is on one that is missing here
_SHARED_HOSTING = (
    "herokuapp.com", "azurewebsites.net", "azurestaticapps.net", "cloudapp.azure.com", "amazonaws.com", "cloudfront.net",
    "appspot.com", "run.app", "web.app", "firebaseapp.com", "github.io", "gitlab.io", "netlify.app", "vercel.app",
    "pages.dev", "workers.dev", "onrender.com", "fly.dev", "ngrok.io", "ngrok-free.app", "trycloudflare.com",
)  # fmt: skip
PLAN_PARAMETERS = {"failOnError": True, "failOnWarning": False, "progressToStdout": True}


def _shared(domain):
    """A domain under which every host belongs to someone else, such as co.uk or herokuapp.com."""
    return bool(_SHARED_SUFFIX.fullmatch(domain)) or any(domain == d or domain.endswith(f".{d}") for d in _SHARED_HOSTING)


def linked_origins(result, target):
    """Other hosts of the target's own domain that the app contacted during the login test, such as its API."""
    parsed = urlparse(target)
    host = parsed.hostname or ""
    labels = host.split(".")
    if len(labels) < 2 or labels[-1].isdigit() or ":" in host:  # localhost or an IP address
        return []
    parent = ".".join(labels[1:]) if len(labels) > 2 else host
    if _shared(parent):
        parent = host
    seen = [d for key in ("domains", "domainsPartiallyOutOfScope", "domainsOutOfScope") for d in result.get(key) or []]
    for step in (s for d in result.get("diagnostics") or [] for s in d.get("steps") or []):
        lines = [(m.get("requestHeader") or "").split("\n", 1)[0].split() for m in step.get("messages") or []]
        seen += [step.get("url"), *(line[1] for line in lines if len(line) > 1)]
    out = set()
    for url in seen:
        url = urlparse(url if "://" in (url or "") else f"{parsed.scheme}://{url or ''}")
        name = url.hostname or ""
        if url.scheme in ("http", "https") and name != host and f".{name}".endswith(f".{parent}"):
            out.add(origin(url.geturl()))
    return sorted(out)


def login_requests(result, limit=60):
    """What the app asked for during the login test and how it was answered, per login step: shows where a login stops."""
    lines = []
    for step in (s for d in result.get("diagnostics") or [] for s in d.get("steps") or []):
        seen = []
        for message in step.get("messages") or []:
            request = (message.get("requestHeader") or "").split("\n", 1)[0].split()
            answer = (message.get("responseHeader") or "").split("\n", 1)[0].split()
            if len(request) < 2:
                continue
            code = answer[1] if len(answer) > 1 else "no answer"
            url = request[1].split("?")[0].split("#")[0]  # a query can hold a token
            if code[:1] in "23" and re.search(r"\.(js|css|map|png|jpe?g|gif|svg|ico|webp|woff2?|ttf|eot)$", url, re.I):
                continue
            entry = f"{code} {request[0]} {url}"
            if entry not in seen:
                seen.append(entry)
        if seen:
            lines.append(f"[INFO] Login step {step.get('id')} ({step.get('description')}): {'; '.join(seen)}")
    return lines[-limit:]


class WebScan:
    def __init__(
        self, target, profile="baseline", minutes=None, include=None, exclude=None, login_url=None, username=None,
        password=None, logged_in_regex=None, logged_out_regex=None, poll_url=None, zest=None, totp_secret=None,
        totp_period=30, totp_digits=6, totp_algorithm="SHA1", kind="web",
    ):  # fmt: skip
        self.target, self.profile, self.minutes = normal_url(target.split("#")[0]).rstrip("/"), PROFILES[profile], minutes
        self.include, self.exclude = [u.split("#")[0] for u in include or []], exclude or []
        self.linked = []  # crawled and checked, but not attacked: it can be a shared API or sign-in server
        self.username, self.password = username, password
        self.logged_in_regex, self.logged_out_regex, self.poll_url = logged_in_regex, logged_out_regex, poll_url
        self.totp_secret, self.totp_period = totp_secret, totp_period
        self.totp_digits, self.totp_algorithm = totp_digits, totp_algorithm
        self.session_method = "autodetect"
        self.crawled = None  # URLs the browser crawl found
        self.steps = TOTP_STEPS if totp_secret else None
        if zest:
            recording = ZestLogin(username, password, login_url, totp_secret, totp_digits)
            self.steps = recording.zest_to_steps(zest)
            login_url = recording.login_url  # a recording also names the page it starts at
            if not login_url:
                raise ModuleException("The recording has no start page; give --login-url", StatusCode.FIELD_VALUE_ERROR)
        self.login_url = login_url

    # ---------------- plans ----------------

    def _user(self):
        credentials = {"username": "${dastUser}", "password": "${dastPass}"}
        if self.totp_secret:
            credentials["totp"] = {
                "secret": "${totpSecret}", "period": self.totp_period,
                "digits": self.totp_digits, "algorithm": self.totp_algorithm,
            }  # fmt: skip
        return {"name": "dast-user", "credentials": credentials}

    def _vars(self):
        return {"dastUser": self.username, "dastPass": self.password, "totpSecret": self.totp_secret or ""}

    def _verification(self):
        if not (self.logged_in_regex or self.logged_out_regex):
            return {"method": "autodetect"}
        out = {"method": "response"}
        if self.poll_url:
            out = {"method": "poll", "pollUrl": self.poll_url, "pollFrequency": 60, "pollUnits": "requests"}
        if self.logged_in_regex:
            out["loggedInRegex"] = self.logged_in_regex
        if self.logged_out_regex:
            out["loggedOutRegex"] = self.logged_out_regex
        return out

    def login_plan(self):
        """Only logs in, and reports how the session and its verification were detected."""
        include = scope_regexes([self.target.split("?")[0], *self.include, origin(self.login_url)], self.target)
        parsed = urlparse(self.login_url)
        labels = (parsed.hostname or "").split(".")
        if len(labels) >= 3 and not labels[-1].isdigit() and not _shared(".".join(labels[1:])):
            # sibling subdomains (the API host), so the session token is seen
            include.append(f"{re.escape(parsed.scheme + '://')}([^/]+\\.)?{re.escape('.'.join(labels[1:]))}(?:[:/?#].*)?")
        context = {
            "name": "login-test",
            "urls": [self.target],
            "includePaths": include,
            "authentication": {
                "method": "browser",
                "parameters": {
                    "loginPageUrl": self.login_url, "loginPageWait": 20, "browserId": "firefox-headless",
                    "diagnostics": True, **({"steps": self.steps} if self.steps else {}),
                },
                "verification": self._verification(),
            },
            "sessionManagement": {"method": self.session_method},
            "users": [self._user()],
        }  # fmt: skip
        return {
            "env": {"vars": self._vars(), "contexts": [context], "parameters": PLAN_PARAMETERS},
            "jobs": [
                {
                    "type": "passiveScan-config",
                    "parameters": {"disableAllRules": True},
                    "rules": [
                        {"id": 10111, "name": "Authentication Request Identified", "threshold": "medium"},
                        {"id": 10112, "name": "Session Management Response Identified", "threshold": "medium"},
                        {"id": 10113, "name": "Verification Request Identified", "threshold": "medium"},
                    ],
                },
                {"type": "requestor", "name": "warm-up", "parameters": {}, "requests": [{"url": self.login_url}]},
                {
                    "type": "requestor", "name": "login", "parameters": {"user": "dast-user"},
                    "requests": [{"url": self.login_url}],
                },
                {"type": "passiveScan-wait", "parameters": {}},
                {
                    "type": "report",
                    "parameters": {"template": "auth-report-json", "reportDir": WORK_DIR, "reportFile": "login.json"},
                },
            ],
        }  # fmt: skip

    def scan_plan(self, login_context=None):
        spider, ajax, active = (self.profile[k] for k in ("spider", "ajax", "active"))
        limit = {"maxDuration": self.minutes} if self.minutes else {}
        user = {"user": "dast-user"} if login_context else {}
        context = {
            "name": "target",
            "urls": [self.target],
            "includePaths": scope_regexes([self.target.split("?")[0], *self.include, *self.linked], self.target),
            "excludePaths": [
                *scope_regexes(self.exclude, self.target, any_host=True), *STATIC_FILES, *(LOGOUT_URLS if login_context else []),
            ],
        }
        if login_context:
            context.update(
                authentication=login_context.get("authentication") or {},
                sessionManagement=login_context.get("sessionManagement") or {},
                users=[self._user()],
            )
        contexts = [context]
        jobs = [
            {
                "type": "passiveScan-config",
                "parameters": {"disableAllRules": False, "enableTags": False, "scanOnlyInScope": True},
            },
            {"type": "spider", "parameters": {"context": "target", **user, **spider, **limit}},
            {
                "type": "spiderAjax",
                "parameters": {
                    "context": "target", **user, **ajax, **limit, "inScopeOnly": True, "logoutAvoidance": True,
                    "browserId": "firefox-headless", "reloadWait": 1000, "runOnlyIfModern": False,
                    "scopeCheck": "Flexible",
                },
            },
            {"type": "passiveScan-wait", "parameters": {"maxDuration": 2}},
        ]  # fmt: skip
        if active:
            attacked = "target"
            if self.linked:
                attacked = "attack"
                contexts.append({
                    **context, "name": attacked, "users": [{**self._user(), "name": "dast-attack-user"}],
                    "includePaths": scope_regexes([self.target.split("?")[0], *self.include], self.target),
                })  # fmt: skip
                user = {"user": "dast-attack-user"}
            jobs.append({"type": "activeScan", "parameters": {"context": attacked, **user, "threadPerHost": 4, **active}})
        jobs.append(
            {
                "type": "report",
                "parameters": {
                    "template": "traditional-json-plus", "reportDir": WORK_DIR, "reportFile": "report.json",
                    "displayReport": False,
                },
            },
        )  # fmt: skip
        env = {"contexts": contexts, "parameters": PLAN_PARAMETERS}
        if login_context:
            env["vars"] = self._vars()
            jobs.append(  # after the findings report: it also holds the scanner's own login counters for the whole scan
                {
                    "type": "report",
                    "parameters": {"template": "auth-report-json", "reportDir": WORK_DIR, "reportFile": "scan-login.json"},
                },
            )
        return {"env": env, "jobs": jobs}

    # ---------------- run ----------------

    def _run_plan(self, name, plan, timeout=None):
        """Run one automation plan, killing the scanner and its browser after `timeout` seconds. Returns the exit code or None."""
        path = os.path.join(WORK_DIR, name)
        with open(path, "w", encoding="utf-8") as f:
            yaml.safe_dump(plan, f, sort_keys=False)

        def echo(line):
            found = re.match(r"Job spiderAjax found ([\d,.]+) URLs", line)
            if found:
                self.crawled = int(re.sub(r"\D", "", found[1]))
            for secret in (self.password, self.totp_secret):
                line = line.replace(secret, "[REDACTED]") if secret else line
            sys.stdout.write(line)
            sys.stdout.flush()

        return run_engine(
            ["zap.sh", "-Xmx3g", "-cmd", "-silent", "-config", "connection.timeoutInSecs=120",
             "-config", "database.recoverylog=false", "-autorun", path],
            echo, timeout,
        )  # fmt: skip

    def login(self):
        """Test the login on its own first. Returns the context the scan reuses, or raises with the reason."""
        report = os.path.join(WORK_DIR, "login.json")
        timeout = int(os.environ.get("DAST_AUTH_SCAN_TIMEOUT") or 1800)
        result, reasons = {}, []
        for attempt in (1, 2):  # a browser login can time out once on a busy machine
            if os.path.exists(report):
                os.remove(report)
            print(f"[INFO] Testing the login (attempt {attempt}/2)", flush=True)
            code = self._run_plan("login.yaml", self.login_plan(), timeout)
            if os.path.exists(report):
                with open(report, encoding="utf-8") as f:
                    result = json.load(f)
                passed = {i.get("key", "").split(".")[-1]: i.get("passed") for i in result.get("summaryItems") or []}
                if passed.get("auth"):
                    shots = self._save_screenshots(result)
                    print(f"[INFO] Login succeeded; {shots} screenshot(s) saved", flush=True)
                    self.linked = linked_origins(result, self.target)
                    if self.linked:
                        print(f"[INFO] Also crawling hosts the app uses: {', '.join(self.linked)}", flush=True)
                    context = yaml.safe_load(result["afEnv"])["env"]["contexts"][0]
                    check = (context.get("authentication") or {}).get("verification") or {}
                    # "Login succeeded" alone does not tell whether the crawl stays logged in; this line does
                    print(
                        f"[INFO] Session handling: {(context.get('sessionManagement') or {}).get('method')}; "
                        f"logged-in check: {check.get('method')} {check.get('pollUrl') or ''}; "
                        f"not detected: {', '.join(k for k, ok in passed.items() if not ok) or 'nothing'}",
                        flush=True,
                    )
                    for line in login_requests(result):
                        print(line, flush=True)
                    return context
                if not passed.get("session"):
                    self.session_method = "cookie"  # what most sites use; the detection only knows common cookie names
                reasons = [r.get("description") for r in result.get("failureReasons") or [] if r.get("description")]
            else:
                reasons = [f"no result within {timeout} seconds" if code is None else f"scanner exit code {code}"]
        shots = self._save_screenshots(result)
        raise ModuleException(
            f"Login failed: {'; '.join(reasons) or 'the login could not be verified'}."
            + (f" Saved {shots} screenshot(s) of the login." if shots else ""),
            StatusCode.FIELD_VALUE_ERROR,
        )

    @staticmethod
    def _save_screenshots(result):
        """Screenshots of the last login attempt, numbered in order."""
        steps = [s for d in result.get("diagnostics") or [] for s in d.get("steps") or [] if s.get("screenshot")]
        starts = [i for i, s in enumerate(steps) if s.get("description") == "URL Accessed"]
        steps = steps[starts[-1] :] if starts else steps
        for number, step in enumerate(steps, 1):
            with open(os.path.join(OUTPUT_DIR, f"login-{number:02}.png"), "wb") as f:
                f.write(base64.b64decode(step["screenshot"]))
        return len(steps)

    @staticmethod
    def _print_login_state():
        """Per host: how often the scanner logged in, and how many answers it saw as logged in or out during the scan."""
        names = {
            "stats.auth.success": "logins", "stats.auth.failure": "failed logins", "stats.auth.state.loggedin": "logged in",
            "stats.auth.state.assumedin": "assumed logged in", "stats.auth.state.loggedout": "logged out",
            "stats.auth.state.unknown": "unknown", "stats.code.401": "answers 401", "stats.code.403": "answers 403",
        }  # fmt: skip
        try:
            with open(os.path.join(WORK_DIR, "scan-login.json"), encoding="utf-8") as f:
                entries = json.load(f).get("statistics") or []
        except (OSError, ValueError):
            return
        hosts = {}
        for entry in entries:
            if entry.get("key") in names:
                hosts.setdefault(entry.get("site") or "all hosts", []).append(f"{names[entry['key']]} {entry.get('value')}")
        for host, counts in sorted(hosts.items()):
            print(f"[INFO] Login state during the scan, {host}: {', '.join(sorted(counts))}", flush=True)

    def follow_redirect(self):
        """Also scan the https:// or www address of the same site when the target only redirects there."""
        try:  # no credentials are sent, so an internal certificate authority does not matter
            requests.packages.urllib3.disable_warnings()
            with requests.get(self.target, timeout=20, verify=False, stream=True) as resp:  # noqa: S501
                hops = [r.url for r in (*resp.history, resp)]
        except requests.RequestException:
            return  # the scan itself reports a target that does not answer

        def site(url):
            parts = urlparse(origin(url))  # another port is another application
            return re.sub(r"^www\.", "", parts.hostname or ""), parts.port

        path = urlparse(self.target).path
        for hop in dict.fromkeys(origin(h) for h in hops):
            if hop != origin(self.target) and site(hop) == site(self.target):
                old = origin(self.target)
                for urls in (self.include, self.exclude):  # what was said about the old address counts for the new one
                    plain = [normal_url(u) for u in urls if not is_regex(u)]  # an expression is not tied to an address
                    urls += [hop + u[len(old) :] for u in plain if origin(u) == old]
                    if urls is self.include:
                        urls += [hop + u for u in list(urls) if u.startswith("/")]
                self.include.append(hop + path)
                print(f"[INFO] The target redirects to {hop}, which is scanned too", flush=True)
        if site(hops[-1]) != site(self.target) and not self.login_url:
            print(
                f"[WARN] The target redirects to {origin(hops[-1])}, which is not scanned. "
                "If that is the application, use it as --target.",
                flush=True,
            )

    def run(self):
        self.follow_redirect()
        login_context = self.login() if self.login_url else None
        self._run_plan("scan.yaml", self.scan_plan(login_context))
        if login_context:
            self._print_login_state()
        # shortcut: a fixed limit, so a tiny site also gets the warning; compare with a crawl without login if that annoys
        if login_context and self.crawled is not None and self.crawled < 5:
            print(
                f"[WARN] The browser crawl found only {self.crawled} URL(s) after the login, so pages behind the login were "
                "probably not scanned. Check the login screenshots, and add the app's other hosts with --include-url.",
                flush=True,
            )
        finish_report(
            os.path.join(WORK_DIR, "report.json"),
            [self.target, *(u for u in self.include if "://" in u), *self.linked],
            (self.password, self.totp_secret),
            bool(login_context),
        )
