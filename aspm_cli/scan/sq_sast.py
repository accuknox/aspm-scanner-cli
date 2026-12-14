import subprocess
import os
import json
import shlex
import asyncio
from aspm_cli.tool.manager import ToolManager
from aspm_cli.utils import docker_pull
from aspm_cli.utils.docker_runtime import build_docker_run_prefix
from aspm_cli.utils.logger import Logger
from aspm_cli.utils.subprocess_utils import utf8_text
from aspm_cli.utils.sonar_target import resolve_sonar_target
from aspm_cli.utils.ingest_identity import https_repo_url
from urllib.parse import urlsplit

# Git hosts the AccuKnox SonarQube parser builds file links for, matched on the first part of
# the host name. For any other host it currently skips findings that have a file location.
LINKED_GIT_HOSTS = ("github", "gitlab", "bitbucket")


class SQSASTScanner:
    sast_image = os.getenv("SCAN_IMAGE", "public.ecr.aws/k9v9d5v2/sonarsource/sonar-scanner-cli:11.4")
    DEFAULT_SEVERITY = "INFO,MINOR,MAJOR,CRITICAL,BLOCKER,LOW,MEDIUM,HIGH"

    def __init__(self, skip_sonar_scan, command, container_mode=False, repo_url=None, branch=None,
                 commit_sha=None, pipeline_url=None, severity=None, project=None):
        """
        :param command: Raw command string (e.g., "-Dsonar.projectKey=... -Dsonar.token=...").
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

    def run(self):
        try:
            returncode = 0
            if not self.skip_sonar_scan:
                returncode = self._run_sq_scan()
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

            if self.container_mode:
                docker_pull(self.sast_image)
                cmd = build_docker_run_prefix(workdir="/usr/src", host_path=os.getcwd())
                cmd.append(self.sast_image)
                cmd.extend(shlex.split(self.command))
            else:
                cmd = [ToolManager.get_path("sq-sast")] + cmd

            Logger.get_logger().debug(f"Running scan: {' '.join(cmd)}")
            result = subprocess.run(cmd, capture_output=True, **utf8_text())

            if result.stdout:
                Logger.get_logger().debug(result.stdout)
            if result.stderr:
                Logger.get_logger().error(result.stderr)

            return result.returncode
        except Exception as e:
            Logger.get_logger().error(f"Error during SonarQube-based AccuKnox SAST scan: {e}")
            raise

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
