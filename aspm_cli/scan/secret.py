import json
import os
import shlex
import subprocess

from aspm_cli.tool.manager import ToolManager
from aspm_cli.utils import config, docker_pull
from aspm_cli.utils.subprocess_utils import utf8_text
from aspm_cli.utils.docker_runtime import build_docker_run_prefix
from aspm_cli.utils.git_info import GitInfo
from aspm_cli.utils.git_trust import UntrustedRepoError, trust_env
from aspm_cli.utils.incremental import scope_gitleaks, scope_trufflehog
from aspm_cli.utils.logger import Logger
from aspm_cli.utils.secret_prepare import prepare_secret_sarif, secret_asset_identity, write_report
from colorama import Fore

TRUFFLEHOG_IMAGE = "public.ecr.aws/k9v9d5v2/trufflesecurity/trufflehog:3.90.3"
GITLEAKS_IMAGE = "ghcr.io/gitleaks/gitleaks:v8.24.2"

# Exit codes that mean "secrets found"; any other non-zero code is a scan that did not complete.
TRUFFLEHOG_FOUND = 183  # what --fail exits with
GITLEAKS_FOUND = 183    # set with --exit-code: the default, 1, is also what errors exit with
GITLEAKS_MANAGED_OPTIONS = {"--report-format", "-f", "--report-path", "-r", "--report-template", "--exit-code"}


class SecretScanError(RuntimeError):
    """The scanner did not complete, so no secrets found does not mean there are none."""


# Gitleaks options that take no value, so the word after them is not theirs.
GITLEAKS_SWITCHES = {
    "-h", "--help", "-v", "--verbose", "--no-banner", "--no-color", "--redact", "--ignore-gitleaks-allow",
    "--staged", "--pre-commit", "--follow-symlinks", "--no-git",
}


def gitleaks_source(args):
    """The folder Gitleaks reads: --source/-s, or the path given to its git command; '.' by default."""
    paths, rest, i = [], args[1:], 0
    while i < len(rest):
        arg = rest[i]
        if arg in ("--source", "-s"):
            return rest[i + 1] if i + 1 < len(rest) else "."
        if arg.startswith(("--source=", "-s=")):
            return arg.split("=", 1)[1]
        if arg.startswith("-"):
            i += 1 if "=" in arg or arg in GITLEAKS_SWITCHES else 2
            continue
        paths.append(arg)
        i += 1
    return paths[0] if args[:1] == ["git"] and paths else "."


def drop_options(args, names):
    """``args`` without the options in ``names`` (``--x v`` or ``--x=v``), and the values dropped."""
    kept, dropped, i = [], {}, 0
    while i < len(args):
        name, equals, value = args[i].partition("=")
        if name not in names:
            kept.append(args[i])
        elif equals:
            dropped[name] = value
        elif i + 1 < len(args):
            i += 1
            dropped[name] = args[i]
        i += 1
    return kept, dropped


class SecretScanner:
    def __init__(self, command, container_mode=False, engine="trufflehog", changed_files=None, diff_range=None,
                 repo_url=None, repo_branch=None):
        self.command = command
        self.container_mode = container_mode
        self.engine = engine.lower()
        self.changed_files = changed_files  # None = full scan
        self.diff_range = diff_range
        self.repo_url = repo_url
        self.repo_branch = repo_branch

    @property
    def result_file(self):
        return "results.json" if self.engine == "gitleaks" else "results.jsonl"

    @property
    def scan_image(self):
        if self.engine == "gitleaks":
            return os.getenv("GITLEAKS_IMAGE", GITLEAKS_IMAGE)
        return os.getenv("SCAN_IMAGE", TRUFFLEHOG_IMAGE)

    def run(self):
        try:
            Logger.get_logger().debug(f"Starting secret scan using {self.engine}...")
            if self.container_mode:
                docker_pull(self.scan_image)

            if self.engine == "gitleaks":
                return self._run_gitleaks()
            return self._run_trufflehog()
        except SecretScanError as e:
            # Like any other non-zero exit code this follows --softfail; having no result, it uploads nothing.
            Logger.get_logger().error(f"Secret scan did not complete: {e}")
            return config.SOMETHING_WENT_WRONG_RETURN_CODE, None
        except subprocess.CalledProcessError as e:
            Logger.get_logger().error(f"Error during Secret scan: {e}")
            raise

    def _run_trufflehog(self):
        args = self._build_trufflehog_args()
        if args[0] == "git":
            self._warn_if_shallow()
        result = self._execute(self._build_scan_command(args, tool_name="secret"), "TruffleHog")
        if result is None:  # --help
            return config.PASS_RETURN_CODE, None

        found = sum(1 for line in result.stdout.splitlines() if line.strip())
        self._require_result(result, (0, TRUFFLEHOG_FOUND), found)
        covered = self._check_trufflehog_coverage(result.stderr, found)
        with open(self.result_file, "w", encoding="utf-8") as f:
            f.write(result.stdout)
        if not found:
            if covered:
                Logger.get_logger().info("No secrets found. Skipping upload.")
            return result.returncode, None
        Logger.get_logger().info(f"Secrets found: {found}")
        if args[0] == "filesystem":
            Logger.get_logger().warning(
                "AccuKnox cannot import TruffleHog filesystem results yet: the upload is accepted, but AccuKnox "
                "fails to process it, so these secrets will not appear there, and a quality gate on this scan ends "
                "in an error. To scan files, use the gitleaks engine with the command 'detect --source . --no-git'."
            )
        return max(result.returncode, 1), self.result_file  # negative when the scanner was killed

    def _run_gitleaks(self):
        args, leaks_code = self._build_gitleaks_args()
        no_git = "--no-git" in args or args[0] == "dir"
        env = None
        if not no_git:
            env = self._gitleaks_git_env(args)
            self._warn_if_shallow(env)
        # A report left by an earlier scan must never pass for this one's. Emptied rather than
        # removed: a container may only be allowed to write to the existing file.
        if os.path.exists(self.result_file):
            write_report(self.result_file, "")

        cmd = self._build_scan_command(args, tool_name="gitleaks", entrypoint_gitleaks=True)
        result = self._execute(cmd, "Gitleaks", env)
        if result is None:  # --help
            return config.PASS_RETURN_CODE, None

        identity = secret_asset_identity(self.repo_url, self.repo_branch)
        unreadable = None
        try:
            found = prepare_secret_sarif(self.result_file, identity, GitInfo.get_root(), no_git)
        except (OSError, ValueError) as exc:
            found, unreadable = 0, exc
        self._require_result(result, (0, GITLEAKS_FOUND), found)
        if unreadable:
            raise SecretScanError(f"The secret scanner wrote no readable report: {unreadable}") from unreadable
        if not identity:
            Logger.get_logger().warning(
                "Could not determine the repository, so findings will not appear under its name. "
                "Run inside a git checkout, or set ACCUKNOX_REPO_URL and ACCUKNOX_BRANCH."
            )
        # A clean report is uploaded too: it is what tells the platform that earlier findings are gone.
        Logger.get_logger().info(f"Secrets found: {found}" if found else "No secrets found.")
        if result.returncode == GITLEAKS_FOUND:
            # Leaks only in reports kept by earlier scans are no leaks.
            return (leaks_code if found else config.PASS_RETURN_CODE), self.result_file
        return abs(result.returncode), self.result_file  # negative when the scanner was killed

    def _execute(self, cmd, brand: str, env=None):
        """Run the scanner; None for --help."""
        Logger.get_logger().debug(f"Running command: {' '.join(cmd)}")
        result = subprocess.run(cmd, capture_output=True, env=env, **utf8_text())
        stdout = (result.stdout or "").replace(brand, "[scanner]")

        if "--help" in (self.command or ""):
            Logger.log_with_color("INFO", stdout or (result.stderr or "").replace(brand, "[scanner]"), Fore.WHITE)
            return None
        if stdout:
            Logger.get_logger().debug(stdout)
        result.stderr = (result.stderr or "").replace(brand, "[scanner]")
        return result

    @staticmethod
    def _require_result(result, ok_codes, found):
        """Raise when the scanner failed and found nothing: that says nothing about the code.

        What it found before failing (git can break off part-way through the history) is kept.
        """
        log = Logger.get_logger()
        if result.returncode in ok_codes:
            if result.stderr:
                log.debug(result.stderr)
            return
        if result.stderr:
            log.error(result.stderr)
        if not found:
            raise SecretScanError(
                f"The secret scanner failed (exit code {result.returncode}), so the code was not scanned."
            )
        log.warning(f"The secret scan stopped early (exit code {result.returncode}): there may be more secrets.")

    def _check_trufflehog_coverage(self, stderr, found):
        """Whether it read anything. TruffleHog exits 0 even when it could not; only its log tells."""
        errors, chunks = [], None
        for line in (stderr or "").splitlines():
            try:
                entry = json.loads(line)
            except ValueError:
                continue
            if not isinstance(entry, dict):
                continue
            if entry.get("msg") == "encountered errors during scan":
                errors.extend(str(error) for error in entry.get("errors") or ["unknown error"])
            elif entry.get("msg") == "finished scanning":
                chunks = entry.get("chunks")
        if errors and not found and not chunks:
            raise SecretScanError(f"The secret scanner could not read the code: {'; '.join(errors)}")
        if errors:
            Logger.get_logger().warning(f"The secret scan is incomplete: {'; '.join(errors)}")
        elif chunks == 0 and self.changed_files is None:
            Logger.get_logger().warning(
                "The secret scanner read no content, so nothing was checked. Run it from the root of the repository."
            )
            return False
        return True

    def _gitleaks_git_env(self, args):
        """Environment that lets native Gitleaks read a checkout another user owns; None when not needed.

        The scanner images already trust any folder, so container mode needs none.
        """
        if self.container_mode or {"--help", "-h"} & set(args) or args[0] not in ("detect", "protect", "git"):
            return None
        try:
            env, trusted = trust_env(gitleaks_source(args))
        except UntrustedRepoError as e:
            raise SecretScanError(str(e)) from e
        if trusted:
            Logger.get_logger().info(
                f"Git does not trust {trusted} because another user owns it (usual in CI container jobs). "
                "Trusting it for this scan only; no git settings are changed."
            )
        return env

    def _warn_if_shallow(self, env=None):
        if self.changed_files is not None:
            return
        if GitInfo._run_git_command(["rev-parse", "--is-shallow-repository"], env) == "true":
            Logger.get_logger().warning(
                "This is a shallow checkout: secrets that were committed and later deleted are not found, and "
                "findings may be reported again for every new commit. Fetch the full history "
                "(GitHub: fetch-depth: 0, Azure DevOps: fetchDepth: 0, GitLab: GIT_DEPTH: 0)."
            )

    def _build_trufflehog_args(self):
        args = shlex.split(self.command or "")
        forbidden_flags = {"--json", "--fail", "--no-update"}
        sanitized_args = [arg for arg in args if arg not in forbidden_flags]
        if self.changed_files is not None:
            sanitized_args = scope_trufflehog(sanitized_args, self.changed_files, self.diff_range)
        sanitized_args.extend(["--json", "--fail", "--no-update"])
        return sanitized_args

    def _build_gitleaks_args(self):
        """(arguments, exit code to report for leaks).

        The report's format and path are ours: only SARIF in ``result_file`` is uploaded. So is the
        scanner's own exit code for leaks, as by default it is the one it fails with.
        """
        args = shlex.split(self.command or "") or ["detect", "--source", ".", "--no-banner"]
        if self.changed_files is not None:
            args = scope_gitleaks(args, self.diff_range)
        args, dropped = drop_options(args, GITLEAKS_MANAGED_OPTIONS)
        try:
            leaks_code = int(dropped.get("--exit-code", 1))
        except ValueError:
            leaks_code = 1
        return [
            *args,
            "--report-format", "sarif",
            "--report-path", self.result_file,
            "--exit-code", str(GITLEAKS_FOUND),
        ], leaks_code

    def _build_scan_command(self, args, tool_name: str, entrypoint_gitleaks: bool = False):
        if not self.container_mode:
            return [ToolManager.get_path(tool_name), *args]

        cmd = build_docker_run_prefix(workdir="/app")
        if entrypoint_gitleaks:
            cmd.extend(["--entrypoint", "gitleaks"])
        cmd.append(self.scan_image)
        cmd.extend(args)
        return cmd
