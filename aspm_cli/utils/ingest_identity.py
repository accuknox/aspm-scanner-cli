"""Repository identity sent with an upload, so the scan lands under repository > branch.

Without it the backend creates an unparented asset that the Assets page does not list.
Resolution order for each value: explicit ``ACCUKNOX_*`` variable, CI-provider variables,
then the local git checkout. Anything that would not pass the backend's validation (a 400
rejects the whole upload) is dropped here instead. Set ``ACCUKNOX_NO_REPO_IDENTITY=true`` to opt out.
"""
from __future__ import annotations

import os
import re
from typing import Mapping
from urllib.parse import urlsplit, urlunsplit

from aspm_cli.utils.git_info import GitInfo
from aspm_cli.utils.logger import Logger

_SHA = re.compile(r"^[0-9a-fA-F]{7,64}$")
_BRANCH_FORBIDDEN = re.compile(r"[\s\x00-\x1f\x7f~^:?*\[\\]")
_SCP_LIKE = re.compile(r"^(?:[\w.-]+@)?(?P<host>[\w.-]+):(?!//)(?P<path>.+)$")


def _env(env: Mapping[str, str], *names: str) -> str:
    for name in names:
        value = (env.get(name) or "").strip()
        if value:
            return value
    return ""


def _clean_repo_url(url: str) -> str:
    """Drop embedded credentials; keep only URLs of the form host/owner/name."""
    value = url.strip()
    if not value or len(value) > 2048:
        return ""
    if "://" in value:
        parts = urlsplit(value)
        if not parts.hostname:
            return ""
        netloc = parts.hostname + (f":{parts.port}" if parts.port else "")
        value = urlunsplit((parts.scheme, netloc, parts.path, "", ""))
        host, path = parts.hostname, parts.path
    else:
        scp = _SCP_LIKE.match(value)
        host, path = (scp.group("host"), scp.group("path")) if scp else value.partition("/")[::2]
    segments = [segment for segment in path.strip("/").split("/") if segment]
    return value if "." in host and len(segments) >= 2 else ""


def https_repo_url(url: str | None) -> str | None:
    """An SSH remote (git@host:org/repo.git, ssh://git@host/org/repo.git) as https://host/org/repo.git.

    The backend's SonarQube parser reads the host from an http(s) URL and fails the whole
    import on an SSH one. Anything else is returned unchanged.
    """
    value = (url or "").strip()
    if not value:
        return url
    if value.startswith("ssh://"):
        parts = urlsplit(value)
        # The SSH port is not the HTTPS port, so it is dropped.
        return f"https://{parts.hostname}{parts.path}" if parts.hostname else url
    if "://" in value:
        return value
    scp = _SCP_LIKE.match(value)
    if scp:
        return f"https://{scp.group('host')}/{scp.group('path').lstrip('/')}"
    return value


def derive_repository(repo_url: str) -> str:
    """``owner/name`` (nested groups kept) of a repository URL, '' when it cannot be derived.

    This is the form quality-gate policy scopes (``owner/name:branch``) match against.
    """
    value = (repo_url or "").strip()
    if not value:
        return ""
    if "://" in value:
        parts = urlsplit(value)
        host, path = parts.hostname or "", parts.path
    else:
        scp = _SCP_LIKE.match(value)
        host, path = (scp.group("host"), scp.group("path")) if scp else (value.partition("/")[0], value.partition("/")[2])
    segments = [segment for segment in path.strip("/").split("/") if segment]
    if "." not in host or len(segments) < 2:
        return ""
    segments[-1] = segments[-1].removesuffix(".git")
    return "/".join(segments) if segments[-1] else ""


def _clean_branch(branch: str) -> str:
    value = branch.strip().removeprefix("refs/heads/").strip("/")
    if not value or value == "HEAD" or len(value) > 255 or _BRANCH_FORBIDDEN.search(value):
        return ""
    return value


def _ci_repo_url(env: Mapping[str, str]) -> str:
    if env.get("GITHUB_REPOSITORY"):
        return f"{env.get('GITHUB_SERVER_URL', 'https://github.com').rstrip('/')}/{env['GITHUB_REPOSITORY']}"
    return _env(env, "CI_PROJECT_URL", "BITBUCKET_GIT_HTTP_ORIGIN", "BUILD_REPOSITORY_URI", "GIT_URL", "CHANGE_URL")


def _ci_branch(env: Mapping[str, str]) -> str:
    # On pull requests use the source branch: GITHUB_HEAD_REF (GitHub), SYSTEM_PULLREQUEST_SOURCEBRANCH
    # (Azure DevOps) and CHANGE_BRANCH (Jenkins) hold it apart from the merge ref or "PR-12".
    # Azure's BUILD_SOURCEBRANCHNAME keeps only the last segment (feature/x -> x), so the full
    # BUILD_SOURCEBRANCH is preferred when it names a branch.
    azure_branch = _env(env, "BUILD_SOURCEBRANCH")
    azure_branch = azure_branch if azure_branch.startswith("refs/heads/") else ""
    return _env(
        {**env, "AZURE_BRANCH": azure_branch},
        "GITHUB_HEAD_REF", "GITHUB_REF_NAME", "CI_COMMIT_REF_NAME", "BITBUCKET_BRANCH",
        "SYSTEM_PULLREQUEST_SOURCEBRANCH", "AZURE_BRANCH", "BUILD_SOURCEBRANCHNAME",
        "CHANGE_BRANCH", "BRANCH_NAME", "GIT_BRANCH",
    ).removeprefix("refs/heads/").removeprefix("origin/")


def detect_branch(env: Mapping[str, str] | None = None) -> str | None:
    """Branch to record in a scan report: ACCUKNOX_BRANCH, then the CI's branch, then git.

    CI checkouts are often detached (GitHub pull requests, GitLab, Azure DevOps), where git can
    only answer "HEAD"; the backend keys SAST and IaC assets on the branch, so every such build
    would land on one shared "HEAD" asset. Outside CI this is git's answer, unchanged.
    """
    env = os.environ if env is None else env
    return _clean_branch(_env(env, "ACCUKNOX_BRANCH") or _ci_branch(env)) or GitInfo.get_branch_name()


def detect_repo_url(env: Mapping[str, str] | None = None) -> str | None:
    """Repository URL to record in a scan report: ACCUKNOX_REPO_URL, then the CI's, then git's remote.

    Credentials are stripped: some CIs check out with the job token in the remote URL
    (GitLab: https://gitlab-ci-token:<token>@host/...), which must not end up in a report.
    """
    env = os.environ if env is None else env
    return _clean_repo_url(_env(env, "ACCUKNOX_REPO_URL") or _ci_repo_url(env) or GitInfo.get_repo_url() or "") or None


def detect_pipeline_id(env: Mapping[str, str] | None = None) -> str | None:
    """The CI run's id, so a scan report links back to the run that produced it."""
    env = os.environ if env is None else env
    return _env(env, "GITHUB_RUN_ID", "CI_PIPELINE_ID", "BITBUCKET_BUILD_NUMBER", "BUILD_BUILDID", "BUILD_NUMBER") or None


def detect_pipeline_url(env: Mapping[str, str] | None = None) -> str | None:
    env = os.environ if env is None else env
    return _ci_pipeline_url(env) or None


def _ci_pipeline_url(env: Mapping[str, str]) -> str:
    if env.get("GITHUB_RUN_ID") and env.get("GITHUB_REPOSITORY"):
        server = env.get("GITHUB_SERVER_URL", "https://github.com").rstrip("/")
        return f"{server}/{env['GITHUB_REPOSITORY']}/actions/runs/{env['GITHUB_RUN_ID']}"
    return _env(env, "CI_PIPELINE_URL", "CI_JOB_URL", "BUILD_URL")


def collect_ingest_identity(env: Mapping[str, str] | None = None) -> dict[str, str]:
    """Query parameters that place an upload under its repository and branch ({} when unknown)."""
    env = os.environ if env is None else env
    if (env.get("ACCUKNOX_NO_REPO_IDENTITY") or "").strip().lower() in ("1", "true", "yes"):
        return {}
    repo_url = _clean_repo_url(_env(env, "ACCUKNOX_REPO_URL") or _ci_repo_url(env) or GitInfo.get_repo_url() or "")
    params: dict[str, str] = {}
    if not repo_url:
        Logger.get_logger().debug("No repository URL detected; upload will not be attached to a repository.")
    else:
        params["repo_url"] = repo_url
        branch = _clean_branch(_env(env, "ACCUKNOX_BRANCH") or _ci_branch(env) or GitInfo.get_branch_name() or "")
        if branch:
            params["branch"] = branch
    sha = _env(env, "ACCUKNOX_COMMIT_SHA", "GITHUB_SHA", "CI_COMMIT_SHA", "BITBUCKET_COMMIT", "BUILD_SOURCEVERSION", "GIT_COMMIT")
    sha = sha or GitInfo.get_commit_sha() or ""
    if _SHA.match(sha):
        params["commit_sha"] = sha.lower()
    if application := _env(env, "ACCUKNOX_APPLICATION"):
        params["application"] = application
    if pipeline := (_env(env, "ACCUKNOX_PIPELINE_URL") or _ci_pipeline_url(env)):
        params["pipeline_run_url"] = pipeline
    return params
