"""API scan from an OpenAPI/Swagger definition, signed in when credentials are given."""
import json
import os
import re
import sys
from urllib.parse import urlparse

import yaml

from .api_auth import (
    auth_warnings, bearer_url_regex, choose_auth, coverage_lines, create_records, detect_okta_login, fetch_bearer_token,
    fix_path_prefix, harvest_ids, harvest_url, load_spec, redact_token, replacer_job, reset_paths, resolve_login_url,
    scope_spec, skipped_rule_ids, static_auth, write_safe_spec,
)  # fmt: skip
from .api_daemon import DaemonUnavailable, SsoLoginFailed, harvest_sso_ids, run_plan_with_token_refresh
from .base_module import ModuleException, StatusCode
from .common import WORK_DIR, finish_report, run_engine, scope_regexes


class ApiScan:
    _api_scan_config = {"active_scan": {"maxRuleDurationInMins": 3}, "passive_scan": {"maxDuration": 5}}
    _api_scan_minutes = {"baseline": 10, "standard": 45, "full": 45, "extended": 180, "comprehensive": 180}

    def __init__(
        self, target, spec_url=None, spec_text=None, profile="baseline", include=None, exclude=None, login_url=None,
        username=None, password=None, token_field=None, username_field=None, safe_mode=True, kind="api",
    ):  # fmt: skip
        self.target_url, self.spec_url, self.spec_text, self.profile = target.rstrip("/"), spec_url, spec_text, profile
        self.include, self.exclude, self.login_url = include or [], exclude or [], login_url
        self.username, self.password = username, password
        self.token_field, self.username_field, self.safe_mode = token_field, username_field, safe_mode
        self.authentication = "auth" if password else "no_auth"

    def _api_max_scan_mins(self):
        scan_type = self.profile
        return int(os.environ.get("DAST_API_MAX_SCAN_MINS") or self._api_scan_minutes.get(scan_type, 10))

    def _in_scope(self, target_url):
        """Function telling whether a spec path is allowed by Include/Exclude Path, or None when neither is set."""
        include = [re.compile(r) for r in scope_regexes(self.include, target_url)]
        exclude = [re.compile(r) for r in scope_regexes(self.exclude, target_url)]
        if not include and not exclude:
            return None
        base = target_url.rstrip("/")
        return lambda path: (not include or any(r.fullmatch(base + path) for r in include)) and not any(
            r.fullmatch(base + path) for r in exclude
        )

    def _okta_context(self, base, okta, logout_paths):
        """The SSO part of the API has its own browser login; ZAP logs in once and keeps that session for it."""
        return {
            "name": "okta-context",
            "urls": [base + okta["prefix"]],
            "includePaths": [f"{re.escape(base + okta['prefix'])}/.*"],
            "excludePaths": logout_paths,
            "authentication": {
                "method": "browser",
                "parameters": {
                    "loginPageUrl": base + okta["login_path"],
                    "browserId": "firefox-headless",
                    "loginPageWait": 5,
                },
                "verification": {
                    "method": "poll",
                    "loggedOutRegex": r"HTTP/\S+ 401",  # a 403/404 means signed in but not allowed there
                    "pollFrequency": 60,
                    "pollUnits": "requests",
                    "pollUrl": base + okta["check_path"],
                },
            },
            "sessionManagement": {"method": "autodetect", "parameters": {}},
            "users": [{"name": "okta-user", "credentials": {"username": self.username, "password": self.password}}],
        }

    def create_sso_probe_config_yaml(self, okta, urls):
        """A plan that only sends GET requests to `urls` as the browser-login user, to read real ids from the answers."""
        base = (self.target_url or "").rstrip("/")
        plan = {
            "env": {
                "contexts": [self._okta_context(base, okta, [".*[Ll]ogout.*", ".*[Ss]ign[-_]?out.*"])],
                "parameters": {"failOnError": False, "failOnWarning": False},
            },
            "jobs": [
                {
                    "type": "requestor",
                    "name": "read-ids",
                    "parameters": {"user": "okta-user"},
                    "requests": [{"url": url, "method": "GET"} for url in urls],
                },
            ],
        }
        path = os.path.join(WORK_DIR, "sso-probe.yaml")
        with open(path, "w") as f:
            yaml.safe_dump(plan, f, sort_keys=False, default_flow_style=False)
        return path

    def create_apiscan_zap_config_yaml(
        self,
        target_url=None,
        openapi_spec_path=None,
        is_url=False,
        bearer_token=None,
        okta=None,
    ):
        if not openapi_spec_path:
            raise ModuleException(
                "<error>OpenAPI spec file is required</error>",
                StatusCode.FIELD_VALUE_ERROR,
            )

        # ---------------- ENV ----------------
        target_url = target_url if target_url else []
        api_param_name = "apiUrl" if is_url else "apiFile"

        scan_cfg = self._api_scan_config
        max_scan_duration_in_mins = self._api_max_scan_mins()
        max_rule_duration_in_mins = int(
            os.environ.get("DAST_API_MAX_RULE_MINS") or scan_cfg["active_scan"]["maxRuleDurationInMins"],
        )
        max_duration = scan_cfg["passive_scan"]["maxDuration"]

        logout_paths = [".*[Ll]ogout.*", ".*[Ss]ign[-_]?out.*"]  # an active scan that logs out kills the session
        base = (target_url or "").rstrip("/")
        include_paths = scope_regexes(self.include, target_url)
        exclude_paths = scope_regexes(self.exclude, target_url)
        contexts = [
            {
                "name": "api-context",
                "urls": [target_url] if target_url else [],
                **({"includePaths": include_paths} if include_paths else {}),
                "excludePaths": [
                    *logout_paths,
                    *exclude_paths,
                    *([f"{re.escape(base + okta['prefix'])}/.*"] if okta else []),
                ],
            },
        ]
        scan_mins = {"api-context": max_scan_duration_in_mins}
        if okta:
            contexts.append(self._okta_context(base, okta, [*logout_paths, *exclude_paths]))
            scan_mins = {name: max(5, max_scan_duration_in_mins // 2) for name in ("api-context", "okta-context")}

        def active_scan(context):
            return {
                "type": "activeScan",
                "name": f"Active Scan {context}",
                "parameters": {
                    "context": context,
                    **({"user": "okta-user"} if context == "okta-context" else {}),
                    "maxScanDurationInMins": scan_mins[context],
                    "maxRuleDurationInMins": max_rule_duration_in_mins,
                    **{
                        key: int(os.environ[env])
                        for key, env in (("delayInMs", "DAST_API_DELAY_MS"), ("threadPerHost", "DAST_API_THREADS"))
                        if os.environ.get(env)
                    },
                },
                "policyDefinition": {
                    "defaultStrength": os.environ.get("DAST_API_STRENGTH") or "High",
                    "defaultThreshold": os.environ.get("DAST_API_THRESHOLD") or "Low",
                    # 10104 (User Agent Fuzzer) changes the User-Agent, which a device-bound SSO session rejects
                    "rules": [
                        {"id": rule_id, "threshold": "Off"}
                        for rule_id in [
                            *skipped_rule_ids(),
                            *([10104] if context == "okta-context" else []),
                            *([90028] if self.safe_mode else []),  # Insecure HTTP Method: sends PUT, PATCH and DELETE itself
                        ]
                    ],
                },
            }

        yaml_dict = {
            "env": {
                "contexts": contexts,
                "parameters": {
                    "failOnError": True,
                    "failOnWarning": False,
                },
            },
            "jobs": [
                *(
                    [replacer_job(bearer_token, bearer_url_regex(base, okta["prefix"]) if okta else None)]
                    if bearer_token
                    else []
                ),
                {
                    "type": "openapi",
                    "name": "import-openapi",
                    "parameters": {
                        api_param_name: openapi_spec_path,
                        "targetUrl": target_url or "",
                        **({"context": "okta-context", "user": "okta-user"} if okta else {}),
                    },
                },
                {
                    "type": "passiveScan-wait",
                    "name": "Passive Scan Wait",
                    "parameters": {"maxDuration": max_duration},
                },
                *[active_scan(name) for name in scan_mins],
                {
                    "type": "report",
                    "name": "Generate Report",
                    "parameters": {
                        "template": "traditional-json-plus",
                        "reportFile": os.path.join(WORK_DIR, "zap-report.json"),
                    },
                },
            ],
        }

        config_path = os.path.join(WORK_DIR, "config.yaml")
        with open(config_path, "w") as yaml_file:
            yaml.safe_dump(yaml_dict, yaml_file, sort_keys=False, default_flow_style=False)

        return config_path

    @staticmethod
    def _echo(line):
        sys.stdout.write(line)
        sys.stdout.flush()

    def run(self):
        openapi_spec_path = self.spec_url
        if self.spec_text:
            openapi_spec_path = os.path.join(WORK_DIR, "spec-given")
            with open(openapi_spec_path, "w", encoding="utf-8") as f:
                f.write(self.spec_text)

        login_url = resolve_login_url(
            self.authentication,
            self.login_url,
            self.target_url,
        )

        try:
            login_spec = load_spec(openapi_spec_path)  # only used to read the login request body's field names
        except Exception:  # noqa: BLE001 - the usual field names are tried without it
            login_spec = None

        token_only = (
            self.authentication == "auth"
            and not (self.username or "").strip()
            and bool(self.password)
        )
        plan = (
            choose_auth(login_spec, self.target_url, self.login_url, token_only)
            if login_url
            else None
        )

        def login():
            if plan["mode"] != "login":
                return static_auth(plan, self.username, self.password)
            return fetch_bearer_token(
                plan["login_url"], self.username, self.password,
                self.token_field, self.username_field, login_spec, plan["grant"],
            )  # fmt: skip

        tokens = []
        bearer_token = login() if login_url else None
        if bearer_token:
            tokens.append(bearer_token)
            print(f"[INFO] API sign-in done ({plan['mode']}); the credential is added to scan requests")

        def redact(line):
            for token in tokens:
                line = line.replace(token, "[REDACTED]")
            return line

        try:  # a spec whose paths do not match the API would make every request a 404
            fixed_spec, path_note = fix_path_prefix(load_spec(openapi_spec_path), self.target_url, bearer_token)
        except Exception:  # noqa: BLE001 - only ever adds information
            fixed_spec, path_note = None, None
        if path_note:
            print(path_note)
        if fixed_spec is not None:
            openapi_spec_path = os.path.join(WORK_DIR, "spec-fixed.json")
            with open(openapi_spec_path, "w", encoding="utf-8") as f:
                json.dump(fixed_spec, f, default=str)

        safe_mode = self.safe_mode
        in_scope = self._in_scope(self.target_url)
        known_ids = {}
        if os.environ.get("DAST_API_HARVEST_IDS", "1") != "0":
            try:
                id_spec = load_spec(openapi_spec_path)
                if in_scope:
                    scope_spec(
                        id_spec,
                        in_scope,
                    )  # the id harvest calls the spec's GET lists: not those outside the scope
                known_ids = harvest_ids(id_spec, self.target_url, bearer_token)
                if not safe_mode:
                    made = create_records(id_spec, self.target_url, bearer_token, known_ids)
                    print(f"[INFO] Created {made} record(s) with POST to get ids for the {{id}} routes")
                print(
                    f"[INFO] Collected {sum(map(len, known_ids.values()))} real ids from the API to use as request values",
                )
            except Exception as e:  # noqa: BLE001 - only ever adds information
                print(f"[WARN] Could not collect real ids ({type(e).__name__}); using placeholder ids")
        prepared_path = os.path.join(WORK_DIR, "spec-prepared.json")
        source_spec_path = openapi_spec_path
        try:
            removed = write_safe_spec(
                openapi_spec_path,
                prepared_path,
                strip_unsafe=safe_mode,
                known=known_ids,
                in_scope=in_scope,
            )
            resets = reset_paths(load_spec(source_spec_path))
            if resets:
                print(
                    f"[INFO] Left out {', '.join(resets)}: it restores the API's data and would delete the records the scan uses",
                )
            if safe_mode:
                print(f"[INFO] API safe mode: removed {removed} DELETE/PATCH/PUT operations from the spec")
            openapi_spec_path, is_url = prepared_path, False
        except ModuleException:
            if safe_mode or bearer_token:
                raise  # safe mode and the sign-in both need to read the spec
            # an old no-auth scan keeps working on a spec this code cannot read: ZAP's own parser may still import it
            print("[WARN] The spec could not be prepared; ZAP imports it as given")
            is_url = openapi_spec_path.startswith(("http://", "https://"))

        report_path = os.path.join(WORK_DIR, "zap-report.json")
        config_path = None

        okta = (
            detect_okta_login(load_spec(prepared_path)) if bearer_token and not token_only else None
        )  # the browser login needs a username
        for line in auth_warnings(plan, bool(okta)) if plan else []:
            print(line)
        if okta:
            print(
                f"[INFO] Browser (SSO) login found at {okta['login_path']}; {okta['prefix']}/* is scanned as that user",
            )
            if os.environ.get("DAST_API_HARVEST_IDS", "1") != "0":
                try:
                    spec = load_spec(prepared_path)
                    sso_prefix = f"{urlparse(self.target_url).path.rstrip('/')}{okta['prefix']}/"

                    def next_urls(found, done):
                        urls = []
                        for path, item in (spec.get("paths") or {}).items():
                            if path in done or not path.startswith(okta["prefix"] + "/") or "/oauth2/" in path:
                                continue
                            target = harvest_url(path, item, self.target_url, found) if isinstance(item, dict) else None
                            if target:
                                url, query = target
                                urls.append(
                                    (
                                        path,
                                        url + (("?" + "&".join(f"{k}={v}" for k, v in query.items())) if query else ""),
                                    ),
                                )
                        return urls[:40]

                    sso_ids = harvest_sso_ids(
                        lambda urls: self.create_sso_probe_config_yaml(okta, urls),
                        next_urls,
                        lambda line: self._echo(redact(line)),
                    )
                    for key, values in sso_ids.items():
                        merged = known_ids.setdefault(key, [])
                        merged.extend(v for v in values if v not in merged)
                    write_safe_spec(
                        source_spec_path,
                        prepared_path,
                        strip_unsafe=safe_mode,
                        known=known_ids,
                        in_scope=in_scope,
                    )
                    print(
                        f"[INFO] Collected {sum(map(len, sso_ids.values()))} real ids from {okta['prefix']}/* as the SSO user",
                    )
                except Exception as e:  # noqa: BLE001 - only ever adds information
                    print(
                        f"[WARN] Could not collect real ids for {okta['prefix']}/* ({type(e).__name__}); using placeholder ids",
                    )

        max_wait = (self._api_max_scan_mins() + 30) * 60
        sso_retries = (
            1  # a browser login can time out once on a busy node; the same plan usually works on the second try
        )
        while bearer_token:
            config_path = self.create_apiscan_zap_config_yaml(
                target_url=self.target_url,
                openapi_spec_path=openapi_spec_path,
                is_url=is_url,
                bearer_token=None,
                okta=okta,
            )
            try:
                print(
                    "[INFO] Running ZAP in daemon mode"
                    + (
                        " (the credential is refreshed before it expires)"
                        if getattr(bearer_token, "refreshable", True)
                        else ""
                    ),
                )
                progress = run_plan_with_token_refresh(
                    config_path,
                    login,
                    max_wait,
                    tokens.append,
                    lambda line: self._echo(redact(line)),
                    lambda daemon: print(
                        "\n".join(
                            coverage_lines(
                                load_spec(prepared_path),
                                daemon.requests_seen(),
                                urlparse(self.target_url).path.rstrip("/"),
                            ),
                        ),
                    ),
                    bearer_url_regex(self.target_url, okta["prefix"]) if okta else None,
                    watch_sso=f"{urlparse(self.target_url).path.rstrip('/')}{okta['prefix']}/" if okta else None,
                )
                for problem in progress.get("error") or []:
                    print(f"[WARN] ZAP plan error: {redact(str(problem))}")
            except SsoLoginFailed as e:
                sent = e.args[0]
                statuses = [item[2] for item in sent]
                if sso_retries:
                    sso_retries -= 1
                    os.remove(config_path)  # the plan file holds the password
                    print(
                        f"[WARN] The SSO login did not work; trying it once more (/v2 answered {sorted(set(statuses))})",
                    )
                    continue
                print(
                    "[WARN] The SSO login did not give a working session (check the username and password, and that the "
                    f"user can call {okta['check_path']}); scanning without it. {okta['prefix']}/* answered: "
                    f"{dict(sorted((str(s), statuses.count(s)) for s in set(statuses)))}",
                )
                for method, path, status, names, scheme, body in sent[:8]:
                    print(
                        f"[SSO] {method} {path} -> {status}; sent {','.join(names)}; Authorization: {scheme or 'none'}; reply: {body}",
                    )
                okta = None
                continue
            except DaemonUnavailable as e:
                print(f"[WARN] {e}; falling back to a fixed-token scan")
                os.remove(config_path)
                config_path = None
                okta = None  # without the daemon a failing SSO login cannot be noticed, so it is left out
            break
        if config_path is None:
            config_path = self.create_apiscan_zap_config_yaml(
                target_url=self.target_url,
                openapi_spec_path=openapi_spec_path,
                is_url=is_url,
                bearer_token=bearer_token,
                okta=okta,
            )
            scan_command = ["zap.sh", "-Xmx3g", "-cmd", "-silent", "-autorun", config_path]
            print(f"[INFO] Running: {' '.join(scan_command)}")
            run_engine(scan_command, lambda line: self._echo(redact(line)))

        if not os.path.exists(report_path):
            raise ModuleException("The API scan stopped before it could write a report", StatusCode.FILE_ERROR)
        for token in tokens:
            redact_token(report_path, token)
        finish_report(report_path, [self.target_url], (self.password,), bool(tokens))
