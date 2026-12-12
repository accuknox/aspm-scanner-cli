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

from aspm_cli.utils.logger import Logger

_SCP_LIKE = re.compile(r"^(?:[\w.-]+@)?([\w.-]+):(?!//)(.+)$")
_AT_COMMIT = re.compile(r" at commit [0-9a-f]{7,64}(?=\.?$)")
# Reports this CLI writes into the folder it runs in, which --keep-results leaves there.
_REPORT_NAMES = {"results.json", "results.jsonl", "results_json.json"}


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


def is_kept_report(path: str) -> bool:
    """Whether ``path`` is a report this CLI wrote: Gitleaks, TruffleHog, SAST (Opengrep) or IaC (Checkov).

    Both its name and its layout must match, so a file of the user's own that happens to share the
    name is still scanned.
    """
    if os.path.basename(path) not in _REPORT_NAMES:
        return False
    try:
        with open(path, encoding="utf-8") as handle:
            if path.endswith(".jsonl"):  # TruffleHog: one finding per line
                first = json.loads(next((line for line in handle if line.strip()), "null"))
                return isinstance(first, dict) and "SourceMetadata" in first and "DetectorName" in first
            report = json.load(handle)
    except (OSError, ValueError):
        return False
    if isinstance(report, list):  # Checkov: one entry per framework, then the CLI's own details
        return any(isinstance(entry, dict) and "check_type" in entry for entry in report)
    if not isinstance(report, dict):
        return False
    runs, results = report.get("runs"), report.get("results")
    if isinstance(runs, list):  # SARIF, as Gitleaks writes it
        return any((((run or {}).get("tool") or {}).get("driver") or {}).get("name") == "gitleaks" for run in runs)
    return isinstance(results, list) and any(isinstance(r, dict) and "check_id" in r for r in results)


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

    count, cwd, kept_reports, skipped = 0, os.getcwd(), {}, {}
    for run in report["runs"]:
        if identity and not any(
            ((invocation or {}).get("workingDirectory") or {}).get("uri") for invocation in run.get("invocations") or []
        ):
            invocation = (run.get("invocations") or [{}])[0] or {}
            run["invocations"] = [
                {"executionSuccessful": True, **invocation, "workingDirectory": {"uri": identity}},
                *(run.get("invocations") or [])[1:],
            ]
        if no_git and run.get("results"):
            # A report kept by an earlier scan is not code: it holds copies of secrets found before,
            # and Gitleaks matches its rule descriptions and commit hashes too.
            results = []
            for result in run["results"]:
                uri = _first_uri(result)
                path = uri and (uri if os.path.isabs(uri) else os.path.join(cwd, uri))
                if path and path not in kept_reports:
                    kept_reports[path] = is_kept_report(path)
                if path and kept_reports[path]:
                    skipped[uri] = skipped.get(uri, 0) + 1
                else:
                    results.append(result)
            run["results"] = results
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

    if skipped:
        Logger.get_logger().warning(
            "Skipped what was found in reports kept by earlier scans (--keep-results), which are not part of the code: "
            + ", ".join(f"{uri} ({n})" for uri, n in skipped.items())
            + ". They hold secrets in plain text: delete them when done."
        )
    write_report(result_file, json.dumps(report))
    return count


def _first_uri(result: dict) -> str | None:
    for location in result.get("locations") or []:
        uri = (((location or {}).get("physicalLocation") or {}).get("artifactLocation") or {}).get("uri")
        if uri:
            return uri
    return None
