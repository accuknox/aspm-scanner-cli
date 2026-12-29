import argparse
import glob
import json
import os
import re
import shlex
from aspm_cli.dast_runner.common import is_regex
from aspm_cli.dast_runner.zest import take_credentials
from aspm_cli.scanners.base_scanner import BaseScanner
from aspm_cli.utils.config import ConfigValidator
from aspm_cli.utils.secret_flags import SecretOption
from aspm_cli.scan.dast import DASTScanner as OriginalDASTScanner # Import original scanner logic

SCRIPTS = {"baseline": "zap-baseline.py", "full": "zap-full-scan.py", "api": "zap-api-scan.py"}
PROFILES = ["baseline", "standard", "full", "extended", "comprehensive"]

class DASTScanner(BaseScanner):
    help_text = "Run a DAST scan"
    data_type_identifier = "ZAP"

    def add_arguments(self, parser: argparse.ArgumentParser):
        parser.add_argument("--target", dest="dast_target", metavar="URL", help="URL to scan (with --api-spec: the API's base URL)")
        parser.add_argument(
            "--scan-type",
            choices=[*PROFILES, "api"],
            metavar="{baseline,standard,extended,comprehensive,api}",  # "full" is an earlier type that keeps working
            help="Required with --target. baseline: passive only, 5-10 min. standard: balances speed and depth, ~40 min. "
                 "extended: additional checks, ~80 min. comprehensive: maximum coverage, ~160 min. api: scan an API, "
                 "with --api-spec. All but baseline attack the target, and with --api-spec every type does"
        )
        parser.add_argument(
            "--severity-threshold",
            default="HIGH",
            help="Severity level to fail the scan. Allowed values: LOW, MEDIUM, HIGH. Default is HIGH"
        )
        parser.add_argument("--api-spec", metavar="FILE_OR_URL", help="Scan an API from this OpenAPI/Swagger definition")

        login = parser.add_argument_group("login (each can be exported instead, e.g. DAST_USERNAME for --username)")
        login.add_argument("--login-url", metavar="URL", help="Login page, e.g. https://example.com/login")
        login.add_argument("--username", help="User to scan as")
        login.add_argument(
            "--password", action=SecretOption, env_var="DAST_PASSWORD",
            help="Password. For an API without --username: its token or API key. DAST_PASSWORD keeps it off the command line",
        )
        login.add_argument("--logged-in-regex", metavar="REGEX", help="Text only a logged-in user sees, e.g. Welcome or Dashboard")
        login.add_argument("--logged-out-regex", metavar="REGEX", help="Text only a logged-out user sees, e.g. Login or Sign In")
        login.add_argument("--login-fallback-url", metavar="URL", help="Page after login to look for those texts on")
        login.add_argument(
            "--zst-script", metavar="FILE_OR_NAME",
            help="Recorded login (.zst), instead of all of the above: the login page, username and password are read from it"
        )
        login.add_argument(
            "--totp-secret", action=SecretOption, env_var="DAST_TOTP_SECRET",
            help="Secret key of the authenticator app, for a login with MFA. DAST_TOTP_SECRET keeps it off the command line",
        )

        advanced = parser.add_argument_group("advanced")
        advanced.add_argument(
            "--include-url", action="append", default=[], metavar="URL",
            help="Repeatable. Web app: also scan this URL. API: scan only these. A full URL or a path such as /v2"
        )
        advanced.add_argument(
            "--exclude-url", action="append", default=[], metavar="URL", help="Repeatable. Leave this out of the scan: a full URL, a path such as /admin, or a regular expression "
                 "such as '.*/admin.*'"
        )
        advanced.add_argument(
            "--options",
            default="",
            help="Extra scanner options, e.g. '-m 5' (crawl minutes). For a baseline or full scan without login "
                 "this runs the scanner's own quick script instead"
        )
        advanced.add_argument("--totp-period", type=int, default=30, help="Seconds a TOTP code is valid. Default is 30")
        advanced.add_argument("--totp-digits", type=int, default=6, help="Digits in a TOTP code. Default is 6")
        advanced.add_argument("--totp-algorithm", choices=["SHA1", "SHA256", "SHA512"], default="SHA1")
        advanced.add_argument("--api-username-field", help="Login request field for the username, if it is not detected")
        advanced.add_argument("--api-token-field", help="Login response field with the token, if it is not detected")
        # Kept working but not advertised: the raw command, and container mode (now the default).
        parser.add_argument("--command", default="", help=argparse.SUPPRESS)
        parser.add_argument("--container-mode", action="store_true", help=argparse.SUPPRESS)

    @staticmethod
    def _command(args: argparse.Namespace) -> str:
        """Build the underlying scanner command from --scan-type/--target/--options (or legacy --command)."""
        if args.dast_target and args.scan_type:
            script = SCRIPTS.get(args.scan_type, args.scan_type)
            return shlex.join([script, "-t", args.dast_target]) + f" {args.options}".rstrip()
        if args.dast_target or args.scan_type or args.api_spec:
            raise ValueError(f"{'--scan-type' if args.dast_target else '--target'} is required.")
        return args.command

    @staticmethod
    def _runner_settings(args: argparse.Namespace):
        """Settings for the scan runner, or None when the scanner's own script does the scan."""
        names = (
            "username", "password", "login_url", "totp_secret", "zst_script",
            "logged_in_regex", "logged_out_regex", "login_fallback_url",
        )
        if not args.dast_target:  # a raw command: exported credentials are not meant for it
            if any(getattr(args, name) for name in names):
                raise ValueError("The login options require --target and --scan-type.")
            return None

        given = {name: getattr(args, name) or os.getenv(f"DAST_{name.upper()}") or None for name in names}
        username, password, login_url, totp_secret, zst_script = (given[name] for name in names[:5])
        login = any(given.values())
        scan_type, target, options = args.scan_type, args.dast_target, shlex.split(args.options)

        is_api = bool(args.api_spec)
        if scan_type == "api":
            if not is_api:
                if login:
                    raise ValueError("An API scan with login requires --api-spec (and --target as the API base URL).")
                return None
            scan_type = "baseline"
        scoped = args.include_url or args.exclude_url
        if scan_type in ("baseline", "full") and args.options and not (login or scoped or is_api):
            return None
        if not target.startswith(("http://", "https://")):
            raise ValueError(f"--target must be a full URL such as https://example.com, got '{target}'.")

        for flag, urls in (("--include-url", args.include_url), ("--exclude-url", args.exclude_url)):
            for url in urls:
                if not url.startswith(("http://", "https://", "/")) and not is_regex(url):
                    raise ValueError(f"{flag} must be a full URL or a path that starts with /, got '{url}'.")
                if is_regex(url):
                    if flag == "--include-url" and not is_api and not url.lstrip("^").startswith("/"):
                        raise ValueError(f"--include-url must be a URL or a path for a web app, got the expression '{url}'.")
                    try:
                        re.compile(url)
                    except re.error as e:
                        raise ValueError(f"{flag} '{url}' is not a valid regular expression: {e}") from None

        settings = {
            "target": target, "include": args.include_url, "exclude": args.exclude_url,
            "login_url": login_url, "username": username, "password": password,
        }
        if is_api:
            if zst_script or totp_secret:
                raise ValueError("--zst-script and --totp-secret are for web app scans, not --api-spec.")
            if login and not password:
                raise ValueError("An API scan with login requires --password or DAST_PASSWORD.")
            is_url = args.api_spec.startswith(("http://", "https://"))
            return {
                **settings, "kind": "api", "profile": scan_type,
                "username_field": args.api_username_field, "token_field": args.api_token_field,
                "spec_url": args.api_spec if is_url else None,
                "spec_text": None if is_url else DASTScanner._read(args.api_spec, "--api-spec"),
            }

        recording = None
        if zst_script:
            recording, recorded_username, recorded_password, has_code = DASTScanner._recording(zst_script, username, password)
            settings["username"] = username = username or recorded_username
            settings["password"] = password = password or recorded_password
            if not (username and password):
                raise ValueError("No username and password found in --zst-script; give --username and --password.")
            if has_code and not totp_secret:
                raise ValueError(
                    "The --zst-script login types a one-time code, which has expired. Give the secret key of the "
                    "authenticator app with --totp-secret or DAST_TOTP_SECRET; a recording does not contain it."
                )
        elif login:
            missing = [f"--{name.replace('_', '-')}" for name in (
                "login_url", "username", "password", "logged_in_regex", "logged_out_regex", "login_fallback_url",
            ) if not given[name]]
            if missing:
                raise ValueError(f"A scan with login also requires {', '.join(missing)} (or use --zst-script).")
        try:
            minutes = int(options[options.index("-m") + 1]) if "-m" in options else None
        except (IndexError, ValueError):
            raise ValueError("--options '-m' needs a number of minutes.") from None
        return {
            **settings, "kind": "web", "profile": scan_type, "minutes": minutes, "zest": recording,
            "logged_in_regex": given["logged_in_regex"], "logged_out_regex": given["logged_out_regex"],
            "poll_url": given["login_fallback_url"],
            "totp_secret": "".join((totp_secret or "").split()) or None,  # apps show it in groups of four
            "totp_period": args.totp_period, "totp_digits": args.totp_digits, "totp_algorithm": args.totp_algorithm,
        }

    @staticmethod
    def _recording(name: str, username=None, password=None):
        """Load a recording by path or by name: "Codeberg" finds Codeberg-2026-11-11-09-51-24.zst."""
        found = [name] if os.path.isfile(name) else sorted(glob.glob(f"{glob.escape(name)}*.zst"))
        if len(found) != 1:
            problem = f"matches several files: {', '.join(found)}" if found else "was not found"
            raise ValueError(f"--zst-script '{name}' {problem}.")
        try:
            return take_credentials(json.loads(DASTScanner._read(found[0], "--zst-script")), username, password)
        except (json.JSONDecodeError, AttributeError):
            raise ValueError(f"--zst-script '{found[0]}' is not a Zest recording (JSON).") from None

    @staticmethod
    def _read(path: str, flag: str) -> str:
        try:
            with open(path, encoding="utf-8-sig") as f:
                return f.read()
        except (OSError, UnicodeDecodeError) as e:
            raise ValueError(f"Cannot read {flag} '{path}': {e}") from None

    @staticmethod
    def _in_container(args: argparse.Namespace, settings) -> bool:
        """Only a raw --command that is not one of the packaged scripts can run without the container."""
        return bool(args.container_mode or settings or any(x in args.command for x in SCRIPTS.values()))

    def validate_config(self, args: argparse.Namespace, validator: ConfigValidator):
        args.command = self._command(args)
        settings = self._runner_settings(args)
        validator.validate_dast_scan(args.command, args.severity_threshold, self._in_container(args, settings))

    def run_scan(self, args: argparse.Namespace) -> tuple[int, str]:
        settings = self._runner_settings(args)
        scanner = OriginalDASTScanner(
            args.command,
            args.severity_threshold,
            self._in_container(args, settings),
            runner_settings=settings,
        )
        return scanner.run()
