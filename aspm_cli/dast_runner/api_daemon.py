"""Run a ZAP automation plan in daemon mode so the bearer token can be replaced while the scan is running.

`zap.sh -cmd -autorun` has no API, so the Authorization header it was started with is fixed for the whole scan. Daemon mode
exposes ZAP's API on localhost: the plan is started through it, and the header rule is swapped whenever the token is about to
expire. The token's lifetime is read from the token itself (see api_auth.token_refresh_delay), never assumed.
"""

import json
import os
import re
import secrets
import subprocess
import threading
import time
from urllib.parse import urlparse

import requests

from .base_module import ModuleException, StatusCode
from .api_auth import _collect_uuids, auth_header, resource_noun, token_refresh_delay

PORT = 8090
RULE = "bearer-token"
USER_AGENT_RULE = "sso-user-agent"
SSO_USER_AGENT = "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0"


class DaemonUnavailable(Exception):
    """ZAP's daemon did not come up; the caller can fall back to a plain autorun."""


class SsoLoginFailed(Exception):
    """ZAP could not keep a session from the browser (SSO) login. args[0]: ZapDaemon.sample_requests of the SSO prefix."""


class ZapDaemon:
    def __init__(self, on_line, heap=None, port=PORT, token_url=None):
        self.token_url = token_url
        self.auth_attempts = 0
        self.key = secrets.token_hex(16)
        self.base = f"http://127.0.0.1:{port}"
        self.on_line = on_line
        self.heap, self.port = heap or os.environ.get("DAST_API_HEAP") or "3g", port
        self.proc = None

    def start(self):
        cmd = [
            "zap.sh", f"-Xmx{self.heap}", "-daemon", "-silent", "-host", "127.0.0.1", "-port", str(self.port),
            "-config", f"api.key={self.key}", "-config", "start.checkForUpdates=false",  # the update check can block startup
            "-config", "insights.exitAuto=false",  # the Insights add-on would stop ZAP when its auth checks fail
        ]  # fmt: skip
        self.proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        threading.Thread(target=self._pump, daemon=True).start()

    def _pump(self):
        for line in self.proc.stdout:
            if "Authenticating user" in line:
                self.auth_attempts += 1
            self.on_line(line)

    def api(self, component, kind, name, **params):
        # requests puts the whole URL (the bearer token and API key are in its query) into its error messages
        try:
            resp = requests.get(
                f"{self.base}/JSON/{component}/{kind}/{name}/",
                params={"apikey": self.key, **params},
                timeout=30,
            )
        except requests.RequestException as e:
            raise type(e)(f"ZAP API {component}/{kind}/{name} failed ({type(e).__name__})") from None
        if not resp.ok:
            raise requests.HTTPError(f"ZAP API {component}/{kind}/{name} answered HTTP {resp.status_code}")
        return resp.json()

    def wait_ready(self, timeout=480):  # a busy node took over 200 s to start ZAP with all add-ons
        deadline = time.time() + timeout
        while time.time() < deadline:
            if self.proc.poll() is not None:
                raise DaemonUnavailable("ZAP exited before its API came up")
            try:
                self.api("core", "view", "version")
                return
            except (requests.RequestException, ValueError):
                time.sleep(3)
        raise DaemonUnavailable("ZAP's API did not come up in time")

    def set_token(self, token, generation):
        """Install the new header rule before removing the old one, so no request goes out without the header."""
        if not generation:
            try:  # ZAP keeps its rules across restarts, and a rerun starts a second ZAP in the same home
                self.api("replacer", "action", "removeRule", description=f"{RULE}-0")
            except requests.RequestException:
                pass
        self.api(
            "replacer", "action", "addRule",
            description=f"{RULE}-{generation}", enabled="true", matchType="REQ_HEADER", matchRegex="false",
            matchString=auth_header(token)[0], replacement=auth_header(token)[1], initiators="",
            **({"url": self.token_url} if self.token_url else {}),
        )  # fmt: skip
        if generation:
            self.api("replacer", "action", "removeRule", description=f"{RULE}-{generation - 1}")

    def pin_user_agent(self):
        """Give every request, the browser login included (it goes through this proxy), the same User-Agent.

        Some APIs tie a login session to the device that made it ("Session device mismatch") and drop the session when
        ZAP's own requests come with another User-Agent than the browser that logged in.
        """
        try:
            self.api("replacer", "action", "removeRule", description=USER_AGENT_RULE)
        except requests.RequestException:
            pass
        self.api(
            "replacer", "action", "addRule",
            description=USER_AGENT_RULE, enabled="true", matchType="REQ_HEADER", matchRegex="false",
            matchString="User-Agent", replacement=SSO_USER_AGENT, initiators="",
        )  # fmt: skip

    def requests_seen(self, limit=3000, page=500):
        """(METHOD, path, status) of the first `limit` requests ZAP sent: the spec import comes first, so this shows
        what each operation answered to its first well-formed request."""
        seen = []
        for start in range(0, limit, page):
            messages = self.api("core", "view", "messages", start=start, count=page).get("messages", [])
            for message in messages:
                try:
                    method, url = message["requestHeader"].split(None, 2)[:2]
                    seen.append((method.upper(), urlparse(url).path, int(message["responseHeader"].split(None, 2)[1])))
                except (KeyError, ValueError, IndexError):
                    continue
            if len(messages) < page:
                break
        return seen

    def sample_requests(self, path_prefix, limit=1500, page=500):
        """What ZAP sent under `path_prefix`, for the SSO warning: (METHOD, path, status, request header names, auth scheme,
        start of the response body). Header values are never returned, and token-looking text is masked in the body."""
        out = []
        for start in range(0, limit, page):
            messages = self.api("core", "view", "messages", start=start, count=page).get("messages", [])
            for message in messages:
                try:
                    method, url = message["requestHeader"].split(None, 2)[:2]
                    path = urlparse(url).path
                    if not path.startswith(path_prefix):
                        continue
                    headers = [line.split(":", 1) for line in message["requestHeader"].splitlines()[1:] if ":" in line]
                    names = [name.strip() for name, _ in headers]
                    scheme = next(
                        (v.split()[0] for n, v in headers if n.strip().lower() == "authorization" and v.split()),
                        "",
                    )
                    body = re.sub(r"eyJ[\w.-]+", "[token]", (message.get("responseBody") or "")[:120]).replace(
                        "\n",
                        " ",
                    )
                    out.append(
                        (method.upper(), path, int(message["responseHeader"].split(None, 2)[1]), names, scheme, body),
                    )
                except (KeyError, ValueError, IndexError):
                    continue
            if len(messages) < page:
                break
        return out

    def shutdown(self):
        if not self.proc or self.proc.poll() is not None:
            return
        try:
            self.api("core", "action", "shutdown")
            self.proc.wait(timeout=60)
        except Exception:  # noqa: BLE001 - last resort, the scan is over either way
            self.proc.kill()


def harvest_sso_ids(write_config, next_urls, on_line, rounds=3, max_wait=300):
    """Collect real ids from the SSO part of the API, as the browser-login user, with a short ZAP run of its own.

    next_urls(found, done) -> [(spec path, full url)] that can be requested now; write_config(urls) -> plan file path (a
    `requestor` job as that user). Each round's answers may unlock more urls (/customers gives the id for /customers/{id}),
    so it repeats up to `rounds` times. Returns {lower-cased field: [uuids]}. Read-only: GET requests only.
    """
    daemon = ZapDaemon(on_line)
    daemon.start()
    found, done = {}, set()
    try:
        daemon.wait_ready()
        daemon.pin_user_agent()
        for _ in range(rounds):
            urls = next_urls(found, done)
            if not urls:
                break
            before = int(daemon.api("core", "view", "numberOfMessages")["numberOfMessages"])
            plan_id = daemon.api("automation", "action", "runPlan", filePath=write_config([url for _, url in urls]))[
                "planId"
            ]
            deadline = time.time() + max_wait
            while time.time() < deadline and not daemon.api("automation", "view", "planProgress", planId=plan_id).get(
                "finished",
            ):
                time.sleep(3)
            done.update(path for path, _ in urls)
            total = int(daemon.api("core", "view", "numberOfMessages")["numberOfMessages"])
            for start in range(before, total, 200):
                for message in daemon.api("core", "view", "messages", start=start, count=min(200, total - start)).get(
                    "messages",
                    [],
                ):
                    try:
                        _, url = message["requestHeader"].split(None, 2)[:2]
                        if message["responseHeader"].split(None, 2)[1] == "200":
                            _collect_uuids(
                                json.loads(message["responseBody"]),
                                found,
                                noun=resource_noun(urlparse(url).path),
                            )
                    except (KeyError, ValueError, IndexError):
                        continue
        return found
    finally:
        daemon.shutdown()


def run_plan_with_token_refresh(
    config_path,
    relogin,
    max_wait_secs,
    on_token,
    on_line,
    on_done=None,
    token_url=None,
    watch_sso=None,
):
    """Run the automation plan; re-login and swap the token before it expires. Returns the final plan progress.

    on_token(token) is called for every token in use so the caller can redact it from output and the report.
    on_done(daemon) runs once the plan has finished, while ZAP is still up; its errors never fail the scan.
    token_url is a regex: the header is only added to matching URLs.    watch_sso: the SSO path prefix (e.g. "/v2"); raise SsoLoginFailed when ZAP logs in a second time within the first 10 minutes and nothing under the prefix has answered 2xx (its session check failed
    right after the login), so the caller can rerun without it. ZAP otherwise keeps logging in again and its Insights
    add-on eventually shuts it down.
    """
    daemon = ZapDaemon(on_line, token_url=token_url)
    daemon.start()
    try:
        daemon.wait_ready()
        if watch_sso is not None:
            daemon.pin_user_agent()
        generation = 0
        token = relogin()  # ZAP can take longer to start than a short-lived token lives
        on_token(token)
        daemon.set_token(token, generation)
        plan_id = daemon.api("automation", "action", "runPlan", filePath=config_path)["planId"]
        next_refresh = time.time() + token_refresh_delay(token)
        started = time.time()
        deadline = started + max_wait_secs
        failed_polls = 0
        checked = 0  # the login count the SSO check last looked at
        while True:
            time.sleep(5)
            try:
                progress = daemon.api("automation", "view", "planProgress", planId=plan_id)
                failed_polls = 0
            except (requests.RequestException, ValueError):
                failed_polls += 1  # a busy ZAP can miss one poll; only give up when it keeps failing
                if failed_polls >= 6:
                    raise
                continue
            if progress.get("finished"):
                if on_done:
                    try:
                        on_done(daemon)
                    except Exception as e:  # noqa: BLE001 - a report must never fail the scan
                        print(f"[WARN] coverage report skipped ({type(e).__name__})")
                return progress
            if (
                watch_sso is not None
                and daemon.auth_attempts >= 2
                and daemon.auth_attempts != checked
                and time.time() - started < 600
            ):
                # a second login is normal (each job that runs as the user logs in); it only means a failure when the API
                # never accepted the session, i.e. nothing under the prefix (besides the login pages) answered 2xx
                checked = daemon.auth_attempts
                try:
                    seen = daemon.sample_requests(watch_sso)
                except Exception:  # noqa: BLE001 - ZAP may be busy; look again at the next login
                    checked = 0
                    seen = None
                if seen is not None and not any(
                    200 <= status < 300 and "/oauth2/" not in path for _, path, status, *_ in seen
                ):
                    raise SsoLoginFailed(seen)
            if time.time() > deadline:
                raise ModuleException("<error>DAST API scan timed out</error>", StatusCode.SUBPROCESS_ERROR)
            if time.time() >= next_refresh:
                try:
                    token = relogin()
                    generation += 1
                    on_token(token)
                    daemon.set_token(token, generation)
                    next_refresh = time.time() + token_refresh_delay(token)
                    print("[INFO] bearer token refreshed")
                except Exception as e:  # noqa: BLE001 - keep scanning with the old token, retry shortly
                    print(f"[WARN] bearer token refresh failed ({type(e).__name__}); retrying in 60s")
                    next_refresh = time.time() + 60
    finally:
        daemon.shutdown()
