import argparse

from aspm_cli.scanners.base_scanner import BaseScanner
from aspm_cli.scan.secret import SecretScanner as OriginalSecretScanner
from aspm_cli.utils.config import ConfigValidator
from aspm_cli.utils.ingest_identity import detect_branch, detect_repo_url


class SecretScanner(BaseScanner):
    help_text = "Run secret scan using TruffleHog or Gitleaks"
    data_type_identifier = "TruffleHog"

    def __init__(self, engine: str = "trufflehog"):
        super().__init__()
        self.engine = engine.lower()
        self.data_type_identifier = "DS" if self.engine == "gitleaks" else "TruffleHog"

    def add_arguments(self, parser: argparse.ArgumentParser):
        parser.add_argument(
            "--command",
            type=str,
            required=True,
            help="Scanner args (TruffleHog: 'git file://.'; Gitleaks: 'detect --source .')",
        )
        parser.add_argument(
            "--container-mode",
            action="store_true",
            help="Run in container mode",
        )
        parser.add_argument(
            "--engine",
            choices=["trufflehog", "gitleaks"],
            default="trufflehog",
            help="Secret scanner engine (default: trufflehog)",
        )
        parser.add_argument("--repo-url", default=detect_repo_url(), help="Git repository URL (gitleaks: names the asset)")
        parser.add_argument("--repo-branch", default=detect_branch(), help="Git repository branch (gitleaks: names the asset)")

    def validate_config(self, args: argparse.Namespace, validator: ConfigValidator):
        validator.validate_secret_scan(args.command, args.container_mode, args.engine)

    def run_scan(self, args: argparse.Namespace) -> tuple[int, str]:
        engine = args.engine.lower()
        self.engine = engine
        self.data_type_identifier = "DS" if engine == "gitleaks" else "TruffleHog"
        scanner = OriginalSecretScanner(args.command, args.container_mode, engine=engine,
                                        changed_files=getattr(args, "changed_files", None),
                                        diff_range=getattr(args, "diff_range", None),
                                        repo_url=args.repo_url, repo_branch=args.repo_branch)
        return scanner.run()
