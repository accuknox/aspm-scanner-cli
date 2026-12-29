import subprocess
import os
import re
import json
import time
import shlex
import base64
import asyncio
import urllib.error
import urllib.request
from aspm_cli.tool.manager import ToolManager
from aspm_cli.utils import docker_pull
from aspm_cli.utils.docker_runtime import build_docker_run_prefix
from aspm_cli.utils.logger import Logger
from aspm_cli.utils.subprocess_utils import utf8_text
from aspm_cli.utils.secret_flags import warn_secret_on_command_line
from aspm_cli.utils.sonar_target import (
    SECRET_PROPERTIES,
    mask_secret_properties,
    parse_sonar_properties,
    resolve_sonar_target,
)
from aspm_cli.utils.ingest_identity import https_repo_url
from aspm_cli.utils.tls import download_context
from urllib.parse import urlencode, urlsplit

# Git hosts the AccuKnox SonarQube parser builds file links for, matched on the first part of
# the host name. For any other host it currently skips findings that have a file location.
LINKED_GIT_HOSTS = ("github", "gitlab", "bitbucket")

# How long to wait for SonarQube to process a scan before fetching its results.
PROCESSING_TIMEOUT_SECONDS = 600
PROCESSING_POLL_SECONDS = 3


class SQSASTScanner:
    sast_image = os.getenv("SCAN_IMAGE", "public.ecr.aws/k9v9d5v2/sonarsource/sonar-scanner-cli:11.4")
    DEFAULT_SEVERITY = "INFO,MINOR,MAJOR,CRITICAL,BLOCKER,LOW,MEDIUM,HIGH"

    def __init__(self, skip_sonar_scan, command, container_mode=False, repo_url=None, branch=None,
                 commit_sha=None, pipeline_url=None, severity=None, project=None):
        """
        :param command: Raw command string (e.g., "-Dsonar.projectKey=... -Dsonar.host.url=...").
            The token is best left out of it: one from SONAR_TOKEN reaches the scanner through its environment.
            Optional: without it the SonarQube scan is skipped and existing results are fetched.
        :param project: SonarQube project key or project URL to fetch results for
        :param container_mode: If True, run sonar-scanner natively instead of Docker
        :param repo_url: Git repository URL
        :param branch: Branch name
        :param commit_sha: Git commit SHA
        :param pipeline_url: CI/CD pipeline URL
        :param severity: Comma-separated severities that fail the scan
        """
        self.command = command or ""
        # Nothing to hand to sonar-scanner without --command: fetch only.
        self.skip_sonar_scan = skip_sonar_scan or not self.command.strip()
        self.container_mode = container_mode
        # AccuKnox fails the whole SonarQube import on an SSH URL, so send the https form.
        self.repo_url = https_repo_url(repo_url)
        self.branch = branch
        self.commit_sha = commit_sha
        self.pipeline_url = pipeline_url
        self.severity = [
            s.strip().upper()
            for s in (severity or self.DEFAULT_SEVERITY).split(",")
            if s.strip()
        ]

        # Values for the fetcher: --project, then -Dsonar.* in --command, then env vars.
        target = resolve_sonar_target(project, self.command)
        self.sonar_project_key = target.project_key
        self.sonar_token = target.token
        self.sonar_host_url = target.host_url
        self.sonar_org_id = target.organization

        # Credentials in the command are on the command line. A token from the environment is
        # handed to sonar-scanner as SONAR_TOKEN instead.
        command_props = parse_sonar_properties(self.command)
        secrets = [name for name in SECRET_PROPERTIES if name in command_props]
        if secrets:
            warn_secret_on_command_line(
                "/".join(f"-D{name}" for name in secrets) + " in the SonarQube scanner arguments", "SONAR_TOKEN"
            )
        self._env_token = None if {"sonar.token", "sonar.login"} & command_props.keys() else self.sonar_token

    def run(self):
        try:
            returncode = 0
            if not self.skip_sonar_scan:
                returncode = self._run_sq_scan()
                if not self._wait_for_processing():
                    # The analysis failed or is not ready: fetching now would return the previous one.
                    return 1, None
            else:
                Logger.get_logger().info(
                    f"SQ SAST scan skipped; fetching existing results for {self.sonar_project_key}."
                )
            if not self.repo_url:
                Logger.get_logger().warning(
                    "No repository URL (pass --repo-url, or run inside a git checkout). "
                    "AccuKnox currently fails to import SonarQube results without one."
                )
            else:
                self._warn_if_host_not_linked()
            result_file = self._run_ak_scan()
            if result_file is None:
                # Nothing to upload; exit code 1 lets --softfail decide pass or fail.
                return 1, None
            self._process_result_file(result_file)
            if self._severity_threshold_met(result_file):
                Logger.get_logger().error(
                    f"Vulnerabilities matching severities: {', '.join(self.severity)} found."
                )
                return 1, result_file
            # Prefer severity gating for findings; still surface scanner hard failures.
            if returncode != 0:
                return returncode, result_file
            return 0, result_file
        except subprocess.CalledProcessError as e:
            Logger.get_logger().error(f"SonarQube-based AccuKnox SAST scan failed: {e}")
            raise

    def _run_sq_scan(self):
        try:
            Logger.get_logger().debug("Starting SonarQube-based AccuKnox SAST scan...")

            cmd = shlex.split(self.command)
            env = {**os.environ, "SONAR_TOKEN": self._env_token} if self._env_token else None

            if self.container_mode:
                docker_pull(self.sast_image)
                cmd = build_docker_run_prefix(workdir="/usr/src", host_path=os.getcwd())
                if env:
                    cmd.extend(["-e", "SONAR_TOKEN"])  # docker copies the value from its own environment
                cmd.append(self.sast_image)
                cmd.extend(shlex.split(self.command))
            else:
                cmd = [ToolManager.get_path("sq-sast")] + cmd

            Logger.get_logger().debug(f"Running scan: {' '.join(mask_secret_properties(cmd))}")
            self._scan_started_at = time.time()
            result = subprocess.run(cmd, capture_output=True, env=env, **utf8_text())
            self._scanner_output = result.stdout or ""

            if result.stdout:
                Logger.get_logger().debug(result.stdout)
            if result.stderr:
                Logger.get_logger().error(result.stderr)

            return result.returncode
        except Exception as e:
            Logger.get_logger().error(f"Error during SonarQube-based AccuKnox SAST scan: {e}")
            raise

    def _find_processing_task_id(self):
        """Id of the SonarQube background task this scan submitted, or None if not found."""
        # The scanner prints "More about the report processing at <host>/api/ce/task?id=<id>".
        match = re.search(r"/api/ce/task\?id=([\w-]+)", getattr(self, "_scanner_output", ""))
        if match:
            return match.group(1)
        task_file = os.path.join(os.getcwd(), ".scannerwork", "report-task.txt")
        try:
            if os.path.getmtime(task_file) < self._scan_started_at:
                return None  # left over from an earlier scan
            with open(task_file, "r") as file:
                for line in file:
                    if line.startswith("ceTaskId="):
                        return line.split("=", 1)[1].strip()
        except OSError:
            return None
        return None

    def _get_processing_status(self, task_id):
        """
        Return (status, detail) of a SonarQube background task.
        status is None when the check failed and is worth retrying, "NO_ACCESS" when it never will work.
        """
        # Only -Dsonar.host.url gets the token, not the URL the scanner printed.
        url = f"{self.sonar_host_url.rstrip('/')}/api/ce/task?{urlencode({'id': task_id})}"
        credentials = base64.b64encode(f"{self.sonar_token or ''}:".encode()).decode()
        request = urllib.request.Request(url, headers={"Authorization": f"Basic {credentials}"})
        try:
            with urllib.request.urlopen(request, timeout=30, context=download_context()) as response:
                task = json.loads(response.read().decode("utf-8")).get("task", {})
        except urllib.error.HTTPError as e:
            if e.code in (401, 403, 404):
                return "NO_ACCESS", f"HTTP {e.code}"
            return None, f"HTTP {e.code}"
        except (urllib.error.URLError, OSError, ValueError) as e:
            return None, str(e)
        return task.get("status"), task.get("errorMessage")

    def _wait_for_processing(self):
        """
        Wait until SonarQube has processed the analysis this scan submitted.

        The scanner only uploads a report; SonarQube processes it in the background.
        Fetching before that finishes returns the previous analysis, or nothing on a
        project's first scan. Returns False if processing failed or didn't finish in time.
        """
        task_id = self._find_processing_task_id()
        if not task_id:
            Logger.get_logger().warning(
                "Could not find the SonarQube background task for this scan, so not waiting for it; "
                "results may be from the previous analysis."
            )
            return True
        Logger.get_logger().info("Waiting for SonarQube to finish processing the analysis...")
        deadline = time.time() + PROCESSING_TIMEOUT_SECONDS
        detail = None
        while time.time() < deadline:
            status, detail = self._get_processing_status(task_id)
            if status == "SUCCESS":
                return True
            if status in ("FAILED", "CANCELED"):
                Logger.get_logger().error(
                    f"SonarQube could not process the analysis ({status}: {detail or 'no reason given'}). "
                    "Nothing was uploaded."
                )
                return False
            if status == "NO_ACCESS":
                Logger.get_logger().warning(
                    f"Could not check SonarQube's background task ({detail}); "
                    "results may be from the previous analysis."
                )
                return True
            time.sleep(PROCESSING_POLL_SECONDS)
        last_error = f" Last error: {detail}." if detail else ""
        Logger.get_logger().error(
            f"SonarQube did not finish processing the analysis within {PROCESSING_TIMEOUT_SECONDS // 60} minutes."
            f"{last_error} Nothing was uploaded; once it has finished, re-run with --project and without --command."
        )
        return False

    def _run_ak_scan(self):
        try:
            Logger.get_logger().debug("Starting AccuKnox SQ Fetcher...")
            try:
                from accuknox_sq_sast.sonarqube_fetcher import SonarQubeFetcher
            except ImportError as e:
                raise RuntimeError(
                    "accuknox-sq-sast is not installed. Reinstall with "
                    "`pip install accuknox-aspm-scanner` to pull it in."
                ) from e
            fetcher = SonarQubeFetcher(
                sq_url=self.sonar_host_url,
                auth_token=self.sonar_token,
                sq_org=self.sonar_org_id,
                report_path=""
            )
            try:
                return asyncio.run(self._fetch_main_branch(fetcher))
            except RuntimeError as e:
                # Raised, with no file saved, when any finding could not be fetched.
                # Returning no file means nothing is uploaded.
                Logger.get_logger().error(
                    f"{str(e).rstrip('.')}. Nothing was uploaded; AccuKnox keeps showing the last complete results."
                )
                return None
        except Exception as e:
            Logger.get_logger().error(f"Error during AccuKnox SQ Fetcher: {e}")
            raise

    async def _fetch_main_branch(self, fetcher):
        """
        Fetch only the SonarQube project's main branch.

        AccuKnox compares each upload with the project's previous upload whatever its
        branch, so uploading other branches would mark main's findings as fixed.
        """
        branches = await fetcher.list_branches(self.sonar_project_key)
        for branch in branches:
            if branch["isMain"]:
                return await fetcher.fetch_branch(self.sonar_project_key, branch["name"])
        raise RuntimeError(f"SonarQube reports no main branch for {self.sonar_project_key}")

    def _warn_if_host_not_linked(self):
        """Warn when AccuKnox will skip findings because it can't link to this git host."""
        host = urlsplit(self.repo_url).hostname or ""
        if host.split(".")[0] in LINKED_GIT_HOSTS:
            return
        Logger.get_logger().warning(
            f"AccuKnox doesn't support git host '{host or self.repo_url}' yet: SonarQube findings "
            "with a file location are currently not imported for it."
        )

    def _process_result_file(self, file_path):
        """Append metadata to result JSON."""
        try:
            with open(file_path, 'r') as file:
                data = json.load(file)

            repo_details = {
                "repository_url": self.repo_url,
                "commit": self.commit_sha,
                "branch": self.branch,
                "pipeline_url": self.pipeline_url
            }

            data["repo_details"] = repo_details

            with open(file_path, 'w') as f:
                json.dump(data, f, indent=2)

            Logger.get_logger().debug("Result file processed successfully.")
        except Exception as e:
            Logger.get_logger().debug(f"Error processing result file: {e}")
            Logger.get_logger().error(f"Error during SQ SAST scan: {e}")
            raise

    def _severity_threshold_met(self, file_path):
        """
        Return True if any SonarQube issue severity or hotspot vulnerability
        probability matches the configured --severity list.
        """
        try:
            with open(file_path, "r") as f:
                data = json.load(f)

            for issue in data.get("issues") or []:
                severity = (issue.get("severity") or "").upper()
                if severity in self.severity:
                    return True

            for hotspot in data.get("hotspots") or []:
                probability = (hotspot.get("vulnerabilityProbability") or "").upper()
                if probability in self.severity:
                    return True

            return False
        except Exception as e:
            Logger.get_logger().error(f"Error evaluating SQ SAST severity threshold: {e}")
            raise
