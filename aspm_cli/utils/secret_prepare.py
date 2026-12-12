"""Make a Gitleaks SARIF report identify the repository, and its findings the same way on every run.

The platform names the asset after ``invocations[].workingDirectory.uri``, which Gitleaks does not
write: without it every Gitleaks upload of a tenant lands on one shared ``sarif_scan`` asset. It
recognises a finding by its rule, location and message, so anything in those that changes between
runs (the commit of a shallow checkout, the agent's own folder) turns one secret into a new finding
per run.
"""
from __future__ import annotations

import json
import os
import re
from urllib.parse import urlsplit

_SCP_LIKE = re.compile(r"^(?:[\w.-]+@)?([\w.-]+):(?!//)(.+)$")
_AT_COMMIT = re.compile(r" at commit [0-9a-f]{7,64}(?=\.?$)")


def normalize_repo_url(url: str | None) -> str:
    """One spelling per repository: https, no credentials, no ``.git``."""
    url = (url or "").strip().rstrip("/")
    if "://" in url:
        parts = urlsplit(url)
        host = parts.hostname or ""
        if parts.scheme in ("http", "https"):
            scheme, port = parts.scheme, f":{parts.port}" if parts.port else ""
        else:  # ssh://, git://: the port belongs to that protocol, not to https
            scheme, port = "https", ""
        url = f"{scheme}://{host}{port}{parts.path}" if host else ""
    else:
        scp = _SCP_LIKE.match(url)
        if scp:
            url = f"https://{scp.group(1)}/{scp.group(2).lstrip('/')}"
        elif url:
            url = f"https://{url}"
    return url.removesuffix(".git")


def secret_asset_identity(repo_url: str | None, branch: str | None) -> str:
    """``<repo-url>:<branch>``, the format app-onboarded scans use; '' when the repository is unknown."""
    repo = normalize_repo_url(repo_url)
    if not repo:
        return ""
    # A detached checkout outside CI only answers "HEAD", which names no branch.
    return f"{repo}:{branch}" if branch and branch != "HEAD" else repo


def _repo_relative(uri: str, repo_root: str, cwd: str, from_cwd: bool) -> str:
    """``uri`` relative to the repository root. ``from_cwd``: relative paths start at the working directory."""
    if os.path.isabs(uri):
        path = os.path.realpath(uri)
    elif from_cwd:
        path = os.path.realpath(os.path.join(cwd, uri))
    else:
        return uri
    root = os.path.realpath(repo_root)
    if not path.startswith(root + os.sep):
        return uri
    return os.path.relpath(path, root).replace(os.sep, "/")


def write_report(path: str, text: str) -> None:
    """Overwrite a report, even one a root container left behind: the folder is still ours."""
    try:
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(text)
    except PermissionError:
        os.remove(path)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(text)


def prepare_secret_sarif(result_file: str, identity: str, repo_root: str | None = None, no_git: bool = False) -> int:
    """Rewrite the report in place and return how many secrets it holds. Raises ValueError if it is not SARIF."""
    with open(result_file, encoding="utf-8") as handle:
        report = json.load(handle)
    if not isinstance(report, dict) or not isinstance(report.get("runs"), list):
        raise ValueError("the scanner's report is not SARIF")

    count = 0
    for run in report["runs"]:
        if identity and not any(
            ((invocation or {}).get("workingDirectory") or {}).get("uri") for invocation in run.get("invocations") or []
        ):
            invocation = (run.get("invocations") or [{}])[0] or {}
            run["invocations"] = [
                {"executionSuccessful": True, **invocation, "workingDirectory": {"uri": identity}},
                *(run.get("invocations") or [])[1:],
            ]
        for result in run.get("results") or []:
            count += 1
            message = result.get("message") or {}
            # The commit stays available in the result's partialFingerprints.
            text = _AT_COMMIT.sub("", message.get("text") or "")
            for location in result.get("locations") or []:
                artifact = ((location or {}).get("physicalLocation") or {}).get("artifactLocation") or {}
                uri = artifact.get("uri")
                if uri and repo_root:
                    # Git mode already reports paths from the repository root.
                    artifact["uri"] = _repo_relative(uri, repo_root, os.getcwd(), from_cwd=no_git)
                    text = text.replace(uri, artifact["uri"])
            if text:
                message["text"] = text

    write_report(result_file, json.dumps(report))
    return count
