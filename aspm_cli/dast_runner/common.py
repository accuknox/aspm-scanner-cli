import json
import os
import re
import signal
import subprocess
import threading
import time
from urllib.parse import quote, quote_plus, urlparse

from .api_auth import redact_sso_secrets
from .base_module import ModuleException, StatusCode

WORK_DIR = "/tmp/dast"  # inside the container: the plans hold credentials and must not reach the host
OUTPUT_DIR = "/zap/wrk"
RESULT_FILE = os.path.join(OUTPUT_DIR, "results.json")
EXIT_GRACE = 15  # seconds; the report is already written when a plan ends
_MESSAGE_KEYS = {"request-header", "request-body", "response-header", "response-body"}


def scope_regexes(urls, target, any_host=False):
    """Regexes that match each URL and everything below it, but not a longer host or path name.

    An entry is a URL, a path (/admin) or a regex (.*/admin.*). A path is below the target's host or below the target itself;
    with `any_host` (for exclusions) it counts on every scanned host.
    """
    scheme, base = urlparse(target).scheme, urlparse(target).path.rstrip("/")
    site = r"https?://[^/]+" if any_host else re.escape(origin(target))
    out = []
    for url in urls or []:
        flags = ""
        if is_regex(url):
            # (?i) stays in front of the host, and "/a.*|/b.*" stays one group behind it
            flags, pattern = re.match(r"((?:\(\?[a-zA-Z]+\))?)\^?(.*)", url, re.S).groups()
            is_path, pattern = pattern.startswith("/"), f"(?:{pattern})"
        else:
            url = url.rstrip("*").rstrip("/")
            if not url:
                continue
            if not url.startswith(("http://", "https://", "/")):
                url = f"{scheme}://{url}"
            is_path = url.startswith("/")
            pattern = re.escape(url if is_path else normal_url(url)).replace(r"\*", ".*")
        prefixes = dict.fromkeys((site, site + re.escape(base))) if is_path else [""]
        out += [f"{flags}{prefix}{pattern}(?:[/?#].*)?" for prefix in prefixes]
    return list(dict.fromkeys(out))


def is_regex(url):
    """Tell a regex from a URL, in which characters such as $, ( and + are normal."""
    return url.startswith("^") or ".*" in url or "\\" in url


def run_engine(args, echo, timeout=None):
    """Run one automation plan, passing its output to `echo`. The engine can stay up for good after a finished plan, so it is
    stopped then, and also after `timeout` seconds. Returns the exit code (0 for a finished plan), or None on a timeout."""
    proc = subprocess.Popen(
        args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace",
        start_new_session=True,  # own process group, so that its browsers are stopped too
    )  # fmt: skip
    finished = threading.Event()

    def pump():
        for line in proc.stdout:
            echo(line)
            if line.startswith("Automation plan "):  # "succeeded!", "warnings:" or "failures:", after the last job
                finished.set()

    reader = threading.Thread(target=pump, daemon=True)
    reader.start()
    deadline = time.monotonic() + timeout if timeout else float("inf")
    while proc.poll() is None and not finished.wait(0.5) and time.monotonic() < deadline:
        pass
    if finished.is_set():
        try:
            proc.wait(timeout=EXIT_GRACE)
        except subprocess.TimeoutExpired:
            pass
    code = proc.poll()
    if code is None and finished.is_set():
        code = 0
    if proc.poll() is None:
        os.killpg(proc.pid, signal.SIGKILL)
        proc.wait()
    reader.join(timeout=10)
    return code


def origin(url):
    parts = urlparse(url)
    default = {"http": ":80", "https": ":443"}.get(parts.scheme, "")
    userinfo, at, host = parts.netloc.rpartition("@")  # a password in the URL keeps its case
    host = host.lower()
    return f"{parts.scheme}://{userinfo}{at}{host[: -len(default)] if default and host.endswith(default) else host}"


def normal_url(url):
    """The URL as the scanner reports it: lowercase host, no default port."""
    parts = urlparse(url)
    return origin(url) + url[len(f"{parts.scheme}://{parts.netloc}") :] if parts.scheme and parts.netloc else url


def _redact(node, secrets, key=""):
    """In recorded traffic always. In the other fields (uri, evidence, otherinfo) only a secret of 8 characters or more:
    a shorter password could also be a word of a URL or a description."""
    if isinstance(node, dict):
        return {k: _redact(v, secrets, k) for k, v in node.items()}
    if isinstance(node, list):
        return [_redact(v, secrets, key) for v in node]
    if isinstance(node, str):
        for secret in secrets:
            if key in _MESSAGE_KEYS or len(secret) >= 8:
                node = node.replace(secret, "[REDACTED]")
    return node


def finish_report(source, urls, secrets=(), authenticated=False):
    """Write the final report: only the scanned sites, without credentials. No scanned site at all is a failed scan."""
    if not os.path.exists(source):
        raise ModuleException("The scan stopped before it could write a report", StatusCode.FILE_ERROR)
    with open(source, encoding="utf-8") as f:
        report = json.load(f)
    allowed = {origin(u) for u in urls}
    report["site"] = [s for s in report.get("site") or [] if origin(s.get("@name", "")) in allowed]
    if not report["site"]:
        raise ModuleException("The scan got no response from the target", StatusCode.FILE_ERROR)
    for site in report["site"]:
        site["alerts"] = [a for a in site.get("alerts") or [] if a.get("name") != "ZAP is Out of Date"]
    forms = {f for s in secrets if s for f in (s, quote(s, safe=""), quote_plus(s), json.dumps(s)[1:-1])}
    report = _redact(report, sorted(forms, key=len, reverse=True))
    with open(source, "w", encoding="utf-8") as f:
        json.dump(report, f)
    if authenticated:
        redact_sso_secrets(source)
    with open(source, encoding="utf-8") as src, open(RESULT_FILE, "w", encoding="utf-8") as dst:
        dst.write(src.read())
