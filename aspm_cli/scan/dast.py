import subprocess
import json
import os
import re
import shlex
import shutil
import tempfile
import uuid

import yaml
from colorama import Fore
from aspm_cli.utils import config, docker_pull
from aspm_cli.utils.subprocess_utils import utf8_text
from aspm_cli.utils.docker_runtime import build_docker_run_prefix, docker_volume_mount
from aspm_cli.utils.logger import Logger
from aspm_cli.tool.manager import ToolManager

RUNNER_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "dast_runner")


def default_dast_image():
    """The image published from this version of the code (.github/workflows/dast-image.yml)."""
    with open(os.path.join(RUNNER_DIR, "release.txt"), encoding="utf-8") as f:
        return f"public.ecr.aws/k9v9d5v2/accuknox-dast:{f.read().strip()}"


class DASTScanner:
    zap_image = os.getenv("SCAN_IMAGE") or default_dast_image()
    result_file = "results.json"
    container_workdir = "/zap/wrk"
    plan_share = "/dast-runner"  # with a plan of the user's: a folder the container's user can always write to
    screenshot_dir = "dast-login-screenshots"

    def __init__(self, command="", severity_threshold=None, container_mode=True, plan_file=None, runner_settings=None):
        """
        :param command: Raw CLI args string for zap scripts, e.g. "zap-baseline.py -t <url> -I"
        :param severity_threshold: Minimum severity to fail on (LOW/MEDIUM/HIGH)
        :param container_mode: Currently only container mode is supported
        :param plan_file: Path to a user-supplied ZAP Automation Framework plan (zap.yaml)
        :param runner_settings: Settings for aspm_cli/dast_runner; when given, it runs the scan instead of `command`
        """
        self.command = command
        self.severity_threshold = severity_threshold
        self.container_mode = container_mode
        self.plan_file = plan_file
        self.runner_settings = runner_settings
        # Unique, because it is deleted after the scan and must never be a file of the user's.
        self.auth_plan_file = f"dast-plan-{uuid.uuid4().hex}.yaml"

    @staticmethod
    def _scrub(text):
        """Keep the underlying engine's name out of user-visible output."""
        return re.sub(r"zaproxy|zap|parosproxy|paros", "dast", text or "", flags=re.I)

    @classmethod
    def _mask_report(cls, node, key=""):
        """The same for the report. What belongs to the scanned application (URLs, responses, evidence) is left as it is."""
        if isinstance(node, dict):
            # "statistics" are the engine's own counters
            return {k: cls._mask_report(v, k) for k, v in node.items() if k != "statistics"}
        if isinstance(node, list):
            return [cls._mask_report(v, key) for v in node]
        if not isinstance(node, str) or key in ("uri", "@name", "@host", "evidence", "response-header", "response-body"):
            return node
        node = re.sub(r"<p>\s*https?://[\w.-]*zaproxy\.org[^<]*</p>|https?://[\w.-]*zaproxy\.org[^\s<\"]*", "", node)
        for old, new in ((r"\bzaproxy@", "dast@"), (r"\bZAP\b", "DAST"), (r"\bzap\.log\b", "dast.log")):
            node = re.sub(old, new, node)
        return node

    def _report_job(self):
        return {
            "type": "report",
            "parameters": {
                "template": "traditional-json",
                "reportDir": self.plan_share,
                "reportFile": os.path.splitext(self.result_file)[0],
            },
        }

    def _write_user_plan(self):
        """Load the user-supplied plan, swap in our own report job, write it for the container to mount."""
        with open(self.plan_file, "r", encoding="utf-8") as f:
            plan = yaml.safe_load(f)
        if not isinstance(plan, dict) or "jobs" not in plan:
            raise ValueError(f"'{self.plan_file}' does not look like a DAST automation plan (missing top-level 'jobs')")
        plan["jobs"] = [job for job in plan["jobs"] if job.get("type") != "report"]
        plan["jobs"].append(self._report_job())
        with open(self.auth_plan_file, "w") as f:
            yaml.safe_dump(plan, f, sort_keys=False)

    @classmethod
    def _stream(cls, cmd, settings):
        """Run the container, logging its output while the scan runs (it can take hours)."""
        with tempfile.TemporaryFile("w+", encoding="utf-8", errors="replace") as errors:
            proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=errors, **utf8_text())
            try:
                try:
                    proc.stdin.write(settings)
                    proc.stdin.close()
                except OSError:
                    pass  # docker stopped before reading them; its error is reported below
                output = []
                for line in proc.stdout:
                    output.append(line)
                    line = cls._scrub(line.rstrip())
                    if line.startswith("[WARN] "):
                        Logger.get_logger().warning(line[7:])
                    else:
                        Logger.get_logger().debug(line)
                proc.wait()
            except BaseException:  # Ctrl+C also reaches docker, which needs a moment to stop the container
                try:
                    proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    proc.kill()
                raise
            errors.seek(0)
            return subprocess.CompletedProcess(cmd, proc.returncode, "".join(output), errors.read())

    def _run_runner(self):
        """Run aspm_cli/dast_runner inside the container; its settings (credentials included) go in over stdin."""
        # In the working directory, which the Docker daemon can already mount (also when the CLI itself is in a container).
        share = tempfile.mkdtemp(prefix=".dast-", dir=".")
        try:
            os.chmod(share, 0o777)  # the container's user is not the one running the CLI
            package = os.path.join(share, "dast_runner")
            os.mkdir(package)
            for name in os.listdir(RUNNER_DIR):
                if name.endswith(".py"):
                    shutil.copyfile(os.path.join(RUNNER_DIR, name), os.path.join(package, name))
                    os.chmod(os.path.join(package, name), 0o644)
            os.chmod(package, 0o755)

            settings = self.runner_settings
            if settings:
                cmd = build_docker_run_prefix(workdir=self.container_workdir, host_path=share)
            else:  # the user's own plan can use files of the working directory
                settings = {"kind": "plan", "plan": f"{self.container_workdir}/{self.auth_plan_file}"}
                cmd = build_docker_run_prefix(workdir=self.container_workdir)
                cmd.extend([*docker_volume_mount(share, self.plan_share), "-e", f"PYTHONPATH={self.plan_share}"])
            cmd.extend(["-i", "-e", "PYTHONDONTWRITEBYTECODE=1", "-e", "PYTHONUNBUFFERED=1"])
            for name in sorted(os.environ):
                if name.startswith(("DAST_API_", "DAST_AUTH_")):
                    cmd.extend(["-e", name])
            ca_bundle = os.getenv("REQUESTS_CA_BUNDLE")
            if self.runner_settings and ca_bundle and os.path.isfile(ca_bundle):  # an internal CA, for the sign-in to an on-prem API
                shutil.copyfile(ca_bundle, os.path.join(share, "ca.pem"))
                os.chmod(os.path.join(share, "ca.pem"), 0o644)
                cmd.extend(["-e", f"REQUESTS_CA_BUNDLE={self.container_workdir}/ca.pem"])
            cmd.extend([self.zap_image, "python3", "-m", "dast_runner"])
            Logger.get_logger().debug(f"Running DAST scan: {self._scrub(' '.join(cmd))}")
            result = self._stream(cmd, json.dumps(settings))

            report = os.path.join(share, os.path.basename(self.result_file))
            if os.path.exists(report):
                shutil.copyfile(report, self.result_file)
            shots = sorted(name for name in os.listdir(share) if name.endswith(".png"))
            if shots:
                shutil.rmtree(self.screenshot_dir, ignore_errors=True)
                os.makedirs(self.screenshot_dir)
                for name in shots:
                    shutil.copyfile(os.path.join(share, name), os.path.join(self.screenshot_dir, name))
                Logger.get_logger().info(f"Login screenshots saved in {self.screenshot_dir}")
            return result
        finally:
            shutil.rmtree(share, ignore_errors=True)

    def run(self):
        try:
            args = shlex.split(self.command) if self.command else []
            joined = shlex.join(args)
            is_recognized_script = any(
                script in joined for script in ("zap-baseline.py", "zap-full-scan.py", "zap-api-scan.py")
            )
            if (self.plan_file or self.runner_settings) and not self.container_mode:
                raise NotImplementedError("This DAST scan requires --container-mode.")

            # A leftover report would be read (and uploaded) as this scan's result if the scan fails.
            if os.path.exists(self.result_file):
                os.remove(self.result_file)

            if self.container_mode:
                docker_pull(self.zap_image, mask=lambda text: self._scrub(text.replace(self.zap_image, "DAST scanner image")))
                Logger.get_logger().debug("Starting DAST scan...")

            if self.runner_settings:
                cmd = None
            elif self.plan_file:
                Logger.get_logger().debug(f"DAST scan: running user-supplied plan '{self.plan_file}'.")
                self._write_user_plan()
                cmd = None
            else:
                sanitized_args = self._build_dast_args(args, is_recognized_script)
                cmd, env = self._build_dast_command(sanitized_args)

            if cmd is None:
                result = self._run_runner()
            else:
                Logger.get_logger().debug(f"Running DAST scan: {self._scrub(' '.join(cmd))}")
                result = subprocess.run(cmd, capture_output=True, env=env, **utf8_text())

            stdout, stderr = self._scrub(result.stdout), self._scrub(result.stderr)
            if stdout and cmd:  # the runner's output is already logged
                Logger.get_logger().debug(stdout)
                if {"-h", "-help", "--help"} & set(args):
                    Logger.log_with_color('INFO', stdout, Fore.WHITE)
                    return config.PASS_RETURN_CODE, None
            if stderr:
                Logger.get_logger().error(stderr)

            for line in stdout.splitlines():
                if line.startswith("[WARN]"):  # e.g. part of the API was scanned without a login
                    Logger.get_logger().warning(line[len("[WARN]"):].strip())

            if not os.path.exists(self.result_file):
                Logger.get_logger().error(
                    f"DAST scan produced no report (exit code {result.returncode}). Last scanner output:\n"
                    + "\n".join(stdout.splitlines()[-10:])
                )
                return config.SOMETHING_WENT_WRONG_RETURN_CODE, None

            try:
                with open(self.result_file, encoding="utf-8") as f:
                    report = self._mask_report(json.load(f))
                with open(self.result_file, "w", encoding="utf-8") as f:
                    json.dump(report, f)
            except ValueError:
                pass  # evaluate_results reports an unreadable report

            exit_code = self.evaluate_results()
            return exit_code, self.result_file if os.path.exists(self.result_file) else None

        except subprocess.CalledProcessError as e:
            Logger.get_logger().error(f"Error during DAST scan: {e}")
            raise
        finally:
            # A plan can hold login credentials in clear text.
            if os.path.exists(self.auth_plan_file):
                os.remove(self.auth_plan_file)

    def _build_dast_args(self, args, is_recognized_script):
        """
        Sanitize the raw command, remove conflicting report flags,
        and enforce JSON output.
        """
        if not self.container_mode and is_recognized_script:
            raise NotImplementedError(
                "DAST scan types currently require --container-mode"
            )

        # ZAP conflicting report flags
        forbidden_flags = []
        if is_recognized_script:
            forbidden_flags = {"-r", "-w", "-x", "-J"}

        sanitized_args = []
        i = 0
        while i < len(args):
            if args[i] in forbidden_flags:
                # Skip the flag and its value
                i += 2
                continue
            sanitized_args.append(args[i])
            i += 1

        if is_recognized_script:
            # Always enforce JSON report at results.json
            sanitized_args.extend([
                "-J", os.path.basename(self.result_file)
            ])

        return sanitized_args

    def _build_dast_command(self, args):
        env = os.environ.copy()

        if not self.container_mode:
            first_arg = os.path.join(ToolManager.get_path("dast"), args[0])
            cmd = [first_arg]

            cmd.extend(args[1:])
            java_home = ToolManager.get_path("dast-java")
            env = os.environ.copy()
            env["JAVA_HOME"] = java_home
            env["PATH"] = java_home + os.pathsep + env.get("PATH", "")
        else:
            cmd = build_docker_run_prefix(workdir=self.container_workdir)
            cmd.extend(["-t", self.zap_image])
            cmd.extend(args)
        return cmd, env

    def evaluate_results(self):
        """
        Parse ZAP JSON report and check alerts against severity threshold.
        """
        risk_map = {"INFORMATIONAL": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3}
        threshold = self.severity_threshold.strip().upper()
        risk_code = risk_map.get(threshold)

        try:
            with open(self.result_file, "r", encoding="utf-8") as f:
                zap_results = json.load(f)

            if "site" not in zap_results:
                # Not the expected ZAP JSON report shape - fail closed rather than silently
                # reporting a clean scan.
                Logger.get_logger().error(
                    f"Unexpected DAST report format (no 'site' key) in {self.result_file}"
                )
                return 1

            alerts = [
                alert for site in zap_results.get("site", [])
                for alert in site.get("alerts", [])
                if int(alert["riskcode"]) >= risk_code
            ]

            if alerts:
                Logger.get_logger().error(
                    f"Found vulnerabilities with severity {threshold} or higher."
                )
                return 1
            else:
                Logger.get_logger().info(
                    f"No vulnerabilities with severity {threshold} or higher found."
                )
                return 0

        except Exception as e:
            Logger.get_logger().error(f"Error evaluating DAST results: {e}")
            return 1
