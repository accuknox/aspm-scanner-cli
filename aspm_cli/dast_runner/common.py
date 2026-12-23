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


def scope_regexes(urls, target):
    """Regexes that match each URL and everything below it, but not a longer host or path name."""
    scheme = urlparse(target).scheme
    out = []
    for url in urls or []:
        url = url.rstrip("*").rstrip("/")
        if url:
            url = url if url.startswith(("http://", "https://")) else f"{scheme}://{url}"
            out.append(re.escape(url) + r"(?:[/?#].*)?")
    return list(dict.fromkeys(out))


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
    host = parts.netloc.lower()
    return f"{parts.scheme}://{host[: -len(default)] if default and host.endswith(default) else host}"


def _redact(node, secrets, key=""):
    """Only in recorded traffic: a short password could also be a word of a URL or a description."""
    if isinstance(node, dict):
        return {k: _redact(v, secrets, k) for k, v in node.items()}
    if isinstance(node, list):
        return [_redact(v, secrets, key) for v in node]
    if isinstance(node, str) and key in _MESSAGE_KEYS:
        for secret in secrets:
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
