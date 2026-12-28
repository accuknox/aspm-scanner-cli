"""Link to the AccuKnox findings page for a scan that was just uploaded.

The link filters the findings page by the scan's display type and the time window of the scan. The
display names follow the scan type, not the upload code: ``TR`` is both the SCA and the container
upload, so the upload code cannot tell them apart.
"""
from datetime import datetime, timedelta, timezone
from urllib.parse import urlencode, urlsplit, urlunsplit
import os

# scan type (registry key, lower case) -> display name the findings page filters by.
FINDINGS_DISPLAY_TYPE = {
    "sast": "sg",
    "sca": "trivy-sca",
    "secret": "secret scanning",
    "iac": "IAC Scan",
    "sq-sast": "sonarqube",
    "dast": "zap",
    "container": "trivy",
    "ml": "MLChecks",
    "sbom": "sbom",
}

# Before the scan start and after the upload, the window the page filters on (values from the link spec).
WINDOW_BEFORE = timedelta(minutes=5)
WINDOW_AFTER = timedelta(hours=1)


def ui_base_url(endpoint: str | None, override: str | None = None) -> str | None:
    """The web UI address: ``ACCUKNOX_UI_URL`` if set, otherwise the endpoint with ``cspm.`` changed to ``app.``."""
    if override:
        return override.rstrip("/")
    if not endpoint:
        return None
    if "://" not in endpoint:
        endpoint = f"https://{endpoint}"
    parts = urlsplit(endpoint)
    host = parts.hostname or ""
    if host.startswith("cspm."):
        host = "app." + host[len("cspm."):]
    port = f":{parts.port}" if parts.port else ""
    return urlunsplit((parts.scheme or "https", f"{host}{port}", "", "", "")).rstrip("/")


def findings_url(scantype: str, ui_base: str, started: datetime, now: datetime | None = None) -> str | None:
    """The findings link for ``scantype`` over its time window, or None when the scan type has no display name."""
    display = FINDINGS_DISPLAY_TYPE.get(scantype.lower())
    if not display:
        return None
    ended = (now or datetime.now(timezone.utc)) + WINDOW_AFTER
    begin = started - WINDOW_BEFORE
    fmt = "%Y-%m-%dT%H:%M:%S.000Z"
    query = urlencode({
        "vulnerability__data_type": display,
        "last_seen": f"{begin.astimezone(timezone.utc).strftime(fmt)},{ended.astimezone(timezone.utc).strftime(fmt)}",
    })
    return f"{ui_base}/issues/findings?{query}"


def findings_url_for_run(scantype: str, endpoint: str | None, started: datetime) -> str | None:
    """The findings link for a finished upload, using ``ACCUKNOX_UI_URL`` when it is set."""
    base = ui_base_url(endpoint, os.getenv("ACCUKNOX_UI_URL"))
    if not base:
        return None
    return findings_url(scantype, base, started)
