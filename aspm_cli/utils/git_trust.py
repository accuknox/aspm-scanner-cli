"""Let one scan read a checkout that git refuses because another user owns it.

CI container jobs hit this all the time: the runner checks the code out as one user and the job
runs as another, often root. Git then refuses the repository (CVE-2022-24765) unless it is listed
in safe.directory. The scan is given that trust for its own process only, and only for the folder
it was asked to scan, as git itself names it. No git configuration is written.
"""
from __future__ import annotations

import os
import re
import shlex
import subprocess

from aspm_cli.utils.subprocess_utils import utf8_text

_REFUSED = ("dubious ownership", "unsafe repository")
# The fix git suggests: "git config --global --add safe.directory <path>"
_SUGGESTED = re.compile(r"safe\.directory\s+(\S.*?)\s*$", re.M)


class UntrustedRepoError(RuntimeError):
    """Git refuses the repository, and the scan cannot safely trust it."""


def refused_folder(stderr: str) -> str | None:
    """The folder git refuses because of its owner, as git names it; None for any other problem."""
    if not any(marker in stderr for marker in _REFUSED):
        return None
    named = _SUGGESTED.findall(stderr)
    if not named:
        return None
    path = named[-1]
    if path.startswith("'"):  # newer git quotes a path that holds special characters
        try:
            path = shlex.split(path)[0]
        except (ValueError, IndexError):
            return None
    return path


def trust_env(folder: str) -> tuple[dict | None, str | None]:
    """(environment for the scanner, folder trusted), or (None, None) when git reads ``folder`` as is.

    Raises UntrustedRepoError when git refuses it and it cannot be trusted safely.
    """
    readable, stderr = _git_reads(folder, None)
    if readable:
        return None, None
    named = refused_folder(stderr)
    if named is None:
        return None, None  # some other problem: the scanner reports it
    fix = f'git config --global --add safe.directory "{named}"'
    if not _same_folder(named, folder):
        # A repository above the scanned folder: exactly what the check is there to stop, as anyone
        # who can write there could have put it there.
        raise UntrustedRepoError(
            f"Git refuses to read {named} because another user owns it. Only the folder being "
            f"scanned is trusted automatically: run the scan from the top of the repository, or "
            f"trust it yourself with: {fix}"
        )
    # The usual way. Older git (Ubuntu 20.04's) ignores it: there git is pointed at the repository
    # instead, which it takes as the user's own choice. Both last for this scan only.
    for env in (_safe_directory_env(named), _git_dir_env(folder)):
        if env is not None and _git_reads(folder, env)[0]:
            return env, named
    raise UntrustedRepoError(
        f"Git refuses to read {named} because another user owns it, and could not be told to trust "
        f"it for this scan only. Trust it yourself with: {fix}"
    )


def _git_reads(folder: str, env: dict | None) -> tuple[bool, str]:
    try:
        result = subprocess.run(
            ["git", "-C", folder, "rev-parse", "--git-dir"],
            env=env, capture_output=True, timeout=30, **utf8_text(),
        )
    except (OSError, subprocess.SubprocessError):
        return True, ""  # no git to ask: nothing to trust, the scanner reports what is wrong
    return result.returncode == 0, result.stderr or ""


def _same_folder(a: str, b: str) -> bool:
    return os.path.normcase(os.path.realpath(a)) == os.path.normcase(os.path.realpath(b))


def _safe_directory_env(folder: str) -> dict | None:
    """safe.directory for this process, the way ``git -c`` passes it to git's child processes."""
    env = dict(os.environ)
    try:
        count = int(env.get("GIT_CONFIG_COUNT") or 0)
    except ValueError:
        return None
    env["GIT_CONFIG_COUNT"] = str(count + 1)
    env[f"GIT_CONFIG_KEY_{count}"] = "safe.directory"
    env[f"GIT_CONFIG_VALUE_{count}"] = folder
    return env


def _git_dir_env(folder: str) -> dict | None:
    if "GIT_DIR" in os.environ:
        return None
    top = os.path.abspath(folder)
    return {**os.environ, "GIT_DIR": os.path.join(top, ".git"), "GIT_WORK_TREE": top}
