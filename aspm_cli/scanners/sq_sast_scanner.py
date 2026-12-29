import argparse
from aspm_cli.scanners.base_scanner import BaseScanner
from aspm_cli.utils.config import ConfigValidator
from aspm_cli.utils.git_info import GitInfo
from aspm_cli.utils.ingest_identity import detect_branch, detect_repo_url
from aspm_cli.scan.sq_sast import SQSASTScanner as OriginalSQSASTScanner 

class SQSASTScanner(BaseScanner):
    help_text = "Run SonarQube Static Application Security Testing (SAST) scan"
    data_type_identifier = "SQ"

    def add_arguments(self, parser: argparse.ArgumentParser):
        parser.add_argument('--skip-sonar-scan', action='store_true', help="Skip the SonarQube scan")
        parser.add_argument(
            "--project",
            help=(
                "SonarQube project key or project URL (e.g. https://<sonarqube>/dashboard?id=<KEY>) "
                "to fetch results for. The token comes from SONAR_TOKEN; with a bare key, the server URL "
                "comes from SONAR_HOST_URL. Without --command the SonarQube scan is skipped."
            ),
        )
        parser.add_argument(
            "--command",
            type=str,
            default="",
            help="Arguments to pass to the SQ scanner (e.g., '-Dsonar.projectKey='<PROJECT KEY>' -Dsonar.host.url=<HOST URL> -Dsonar.organization=<ORG ID>'). "
                 "Set the token as SONAR_TOKEN rather than -Dsonar.token, which puts it on the command line. Optional with --project."
        )
        parser.add_argument(
            "--container-mode",
            action="store_true",
            help="Run in container mode"
        )
        parser.add_argument(
            "--severity",
            default="INFO,MINOR,MAJOR,CRITICAL,BLOCKER,LOW,MEDIUM,HIGH",
            help=(
                "Comma-separated severities that fail the scan. "
                "Matches SonarQube issue severity (INFO,MINOR,MAJOR,CRITICAL,BLOCKER) "
                "and hotspot vulnerabilityProbability (LOW,MEDIUM,HIGH). Defaults to all."
            ),
        )
        parser.add_argument("--repo-url", default=detect_repo_url(), help="Git repository URL")
        parser.add_argument("--branch", default=detect_branch(), help="Git repository branch")
        parser.add_argument("--commit-sha", default=GitInfo.get_commit_sha(), help="Commit SHA for scanning")
        parser.add_argument("--pipeline-url", help="Pipeline URL for scanning")

    def validate_config(self, args: argparse.Namespace, validator: ConfigValidator):
        validator.validate_sq_sast_scan(
            args.skip_sonar_scan, args.command, args.container_mode,
            args.repo_url, args.branch, args.commit_sha, args.pipeline_url,
            args.severity, project=args.project,
        )

    def run_scan(self, args: argparse.Namespace) -> tuple[int, str]:
        scanner = OriginalSQSASTScanner(
            args.skip_sonar_scan, args.command, args.container_mode,
            args.repo_url, args.branch, args.commit_sha, args.pipeline_url,
            severity=args.severity, project=args.project,
        )
        return scanner.run()