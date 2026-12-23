"""
Self-check for DASTScanner: scan settings, login plans and result handling.
"""
import importlib
import json
import os
import re
import sys
import tempfile
import time
from types import SimpleNamespace
from unittest import mock

import pytest
import yaml

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from aspm_cli.dast_runner import api_auth, api_scan, common, web_scan, zest
from aspm_cli.dast_runner.base_module import ModuleException
from aspm_cli.dast_runner.web_scan import WebScan
from aspm_cli.scan import dast
from aspm_cli.scan.dast import DASTScanner
from aspm_cli.scanners.dast_scanner import DASTScanner as DASTCommand
from aspm_cli.utils.config import ConfigValidator
from aspm_cli.utils.scan_runner import scanner_args


def test_no_auth_command_untouched():
    scanner = DASTScanner("zap-baseline.py -t https://example.com")
    sanitized = scanner._build_dast_args(["-t", "https://example.com"], is_recognized_script=True)
    assert sanitized.count("-J") == 1
    assert "--hook" not in sanitized


def test_api_scan_gets_json_report_enforced():
    scanner = DASTScanner("zap-api-scan.py -t openapi.json -f openapi -O https://example.com")
    sanitized = scanner._build_dast_args(
        ["-t", "openapi.json", "-f", "openapi", "-O", "https://example.com"],
        is_recognized_script=True,
    )
    assert sanitized[-2:] == ["-J", "results.json"]


def test_validate_dast_scan_requires_a_target():
    validator = ConfigValidator(scantype="DAST", softfail=False, skip_upload=True)
    with pytest.raises(ValueError):
        validator.validate_dast_scan("", "HIGH", True)
    for removed in ("--dast-plan", "--zap-plan"):  # running an own plan is no longer supported
        with pytest.raises(ValueError):
            scanner_args("DAST", [removed, "plan.yaml"])


def _run(scanner, report=None, stdout="", returncode=0, leftover=None):
    """run() with docker faked. Returns (result, what the container saw, files left behind, logger)."""
    seen = {}

    def fake_run(cmd, **kwargs):
        seen.update(cmd=cmd, input=kwargs.get("input"))
        folder = "."
        if scanner.runner_settings:
            folder = next(name for name in os.listdir(".") if name.startswith(".dast-"))
            seen["runner"] = os.listdir(os.path.join(folder, "dast_runner"))
        if report is not None:
            with open(os.path.join(folder, scanner.result_file), "w", encoding="utf-8") as f:
                json.dump(report, f, ensure_ascii=False)
        return SimpleNamespace(stdout=stdout, stderr="", returncode=returncode)

    cwd = os.getcwd()
    os.chdir(tempfile.mkdtemp())
    try:
        if leftover is not None:
            with open(scanner.result_file, "w") as f:
                json.dump(leftover, f)
        with mock.patch("aspm_cli.scan.dast.docker_pull"), \
                mock.patch("aspm_cli.scan.dast.subprocess.run", fake_run), \
                mock.patch.object(type(scanner), "_stream", lambda self, cmd, settings: fake_run(cmd, input=settings)), \
                mock.patch("aspm_cli.scan.dast.Logger") as logger:
            result = scanner.run()
        return result, seen, os.listdir("."), logger
    finally:
        os.chdir(cwd)


def _settings(*argv):
    args = scanner_args("DAST", list(argv))
    args.command = DASTCommand._command(args)
    return DASTCommand._runner_settings(args)


WEB = ("--scan-type", "standard", "--target", "https://example.com")
LOGIN = (
    "--login-url", "https://example.com/login", "--username", "u", "--password", "s3cret-Pass",
    "--logged-in-regex", "Welcome", "--logged-out-regex", "Sign In", "--login-fallback-url", "https://example.com/me",
)


def test_credentials_only_reach_the_container_over_stdin():
    scanner = DASTScanner(severity_threshold="HIGH", runner_settings=_settings(*WEB, *LOGIN))
    result, seen, files, _ = _run(scanner, report={"site": []})
    assert result == (0, "results.json")
    assert files == ["results.json"]
    assert "s3cret-Pass" not in " ".join(seen["cmd"])
    assert json.loads(seen["input"])["password"] == "s3cret-Pass"
    assert {"__main__.py", "web_scan.py", "api_scan.py"} <= set(seen["runner"])


def test_runner_requires_container_mode():
    with pytest.raises(NotImplementedError):
        DASTScanner(container_mode=False, runner_settings=_settings(*WEB)).run()


def test_existing_commands_keep_the_stock_scripts():
    assert _settings("--scan-type", "baseline", "--target", "https://example.com", "--options=-m 5") is None
    assert _settings("--scan-type", "api", "--target", "openapi.json", "--options=-f openapi") is None
    assert _settings("--command", "zap-baseline.py -t https://example.com -I") is None


def test_simple_login_needs_every_field():
    settings = _settings(*WEB, *LOGIN, "--totp-secret", "ABCD EFGH")
    assert (settings["logged_in_regex"], settings["poll_url"], settings["totp_secret"]) == (
        "Welcome", "https://example.com/me", "ABCDEFGH")
    for i in range(0, len(LOGIN), 2):
        with pytest.raises(ValueError, match=LOGIN[i]):
            _settings(*WEB, *LOGIN[:i], *LOGIN[i + 2:])


def _typed(element, *values):
    return [{"elementType": "ZestClientElementSendKeys", "type": "xpath", "element": element, "value": v} for v in values]


CLICK = {"elementType": "ZestClientElementClick", "type": "xpath", "element": "//button"}


def test_zst_script_by_name(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    # a wrong user name corrected after the password, a password with an @, and one box per digit of the code
    script = {"statements": [
        {"elementType": "ZestClientLaunch", "url": "https://example.com/login"},
        *_typed("//u", "wrong@x.io"), *_typed("//p", "p@ss"), CLICK, *_typed("//u", "a", "alice"), CLICK,
        *[s for n in range(6) for s in _typed(f"//c{n}", str(n))], CLICK]}
    (tmp_path / "App-2026-11-11.zst").write_text(json.dumps(script))
    with pytest.raises(ValueError, match="--totp-secret"):
        _settings(*WEB, "--zst-script", "App")
    settings = _settings(*WEB, "--zst-script", "App", "--totp-secret", "ABC")
    assert (settings["username"], settings["password"]) == ("alice", "p@ss")
    assert "wrong@x.io" not in json.dumps(settings)
    steps = [s["type"] for s in WebScan(**settings).steps]
    assert steps == ["USERNAME", "PASSWORD", "CLICK", "USERNAME", "AUTO_STEPS", "WAIT", "TOTP_FIELD", "CLICK"]
    assert _settings(*WEB, "--zst-script", "App", "--totp-secret", "A", "--password", "new")["password"] == "new"

    (tmp_path / "App-2026-12-01.zst").write_text("{}")
    with pytest.raises(ValueError, match="several files"):
        _settings(*WEB, "--zst-script", "App")
    with pytest.raises(ValueError, match="not found"):
        _settings(*WEB, "--zst-script", "Other")


def test_api_spec_makes_it_an_api_scan(tmp_path):
    spec = tmp_path / "openapi.json"
    spec.write_text("{}")
    target = ("--target", "https://example.com", "--api-spec", str(spec))
    assert [_settings(*target, *more)["profile"] for more in (("--scan-type", "api"), ("--scan-type", "standard"))] == [
        "baseline", "standard"]
    assert _settings(*target, "--scan-type", "api", "--password", "token")["kind"] == "api"


@pytest.mark.parametrize("argv, expected", [
    (WEB, True),
    (("--command", "zap-baseline.py -t https://example.com"), True),
    (("--command", "zap.sh -version"), False),
])
def test_container_is_the_default(argv, expected):
    args = scanner_args("DAST", list(argv))
    args.command = DASTCommand._command(args)
    assert DASTCommand._in_container(args, DASTCommand._runner_settings(args)) is expected


def test_onprem_image_and_ca(tmp_path, monkeypatch):
    bundle = tmp_path / "ca.pem"
    bundle.write_text("cert")
    monkeypatch.setenv("REQUESTS_CA_BUNDLE", str(bundle))
    monkeypatch.setenv("SCAN_IMAGE", "registry.local/dast:1")
    scanner = importlib.reload(dast).DASTScanner(severity_threshold="HIGH", runner_settings=_settings(*WEB))
    _, seen, _, _ = _run(scanner, report={"site": []})
    monkeypatch.delenv("SCAN_IMAGE")
    importlib.reload(dast)
    assert "registry.local/dast:1" in seen["cmd"]
    assert "REQUESTS_CA_BUNDLE=/zap/wrk/ca.pem" in seen["cmd"]


def test_scanner_output_is_logged_while_the_scan_runs():
    script = ("import sys, time; print('got', sys.stdin.read(), flush=True); time.sleep(1); print('zap é', flush=True); "
              "print('oops', file=sys.stderr); sys.exit(3)")
    logged = []
    with mock.patch("aspm_cli.scan.dast.Logger") as logger:
        logger.get_logger().debug.side_effect = lambda line: logged.append((time.monotonic(), line))
        result = DASTScanner._stream([sys.executable, "-X", "utf8", "-c", script], "settings")
    assert [line for _, line in logged] == ["got settings", "dast é"]
    assert logged[1][0] - logged[0][0] > 0.5
    assert (result.returncode, result.stderr.strip()) == (3, "oops")
    assert "zap é" in result.stdout


def test_scanner_warnings_are_shown_without_debug():
    with mock.patch("aspm_cli.scan.dast.Logger") as logger:
        DASTScanner._stream([sys.executable, "-c", "print('[WARN] few pages'); print('other')"], "")
    logger.get_logger().warning.assert_called_once_with("few pages")
    logger.get_logger().debug.assert_called_once_with("other")


@pytest.mark.parametrize("found, login, warns", [("1", True, True), ("198", True, False), ("1,234", True, False), ("1", False, False)])
def test_a_login_scan_that_finds_almost_nothing_warns(tmp_path, monkeypatch, capsys, found, login, warns):
    def engine(args, echo, timeout=None):
        echo(f"Job spiderAjax found {found} URLs\n")
        return 0

    monkeypatch.setattr(web_scan, "WORK_DIR", str(tmp_path))
    monkeypatch.setattr(web_scan, "run_engine", engine)
    monkeypatch.setattr(web_scan, "finish_report", lambda *a: None)
    scan = WebScan("https://example.com", login_url="https://example.com/login" if login else None, username="u", password="p")
    monkeypatch.setattr(scan, "login", lambda: {"authentication": {}})
    monkeypatch.setattr(scan, "follow_redirect", lambda: None)
    scan.run()
    assert ("[WARN] " in capsys.readouterr().out) is warns


def test_default_image_is_the_released_one(monkeypatch):
    monkeypatch.delenv("SCAN_IMAGE", raising=False)
    with open(os.path.join(dast.RUNNER_DIR, "release.txt")) as f:
        version = f.read().strip()
    assert re.fullmatch(r"\d+\.\d+\.\d+", version)
    assert importlib.reload(dast).DASTScanner.zap_image == f"public.ecr.aws/k9v9d5v2/accuknox-dast:{version}"


@pytest.mark.parametrize("argv", [
    (*WEB, "--username", "u"),
    (*WEB, "--totp-secret", "ABC"),
    ("--command", "zap-baseline.py -t https://example.com", *LOGIN),
    ("--target", "https://example.com"),
    ("--target", "https://example.com", "--api-spec", "openapi.json"),
    ("--scan-type", "api", "--target", "openapi.json", *LOGIN),
    ("--scan-type", "standard", "--target", "example.com"),
    ("--api-spec", "openapi.json"),
    ("--scan-type", "standard"),
    ("--scan-type", "api", "--target", "https://example.com", "--api-spec", "missing.json"),
    (*WEB, "--options=-m x"),
])
def test_unusable_settings_are_rejected(argv):
    with pytest.raises(ValueError):
        _settings(*argv)


def test_credentials_from_the_environment(monkeypatch):
    for flag, value in zip(LOGIN[::2], LOGIN[1::2]):
        monkeypatch.setenv("DAST_" + flag[2:].upper().replace("-", "_"), value)
    assert _settings(*WEB) == _settings(*WEB, *LOGIN)
    assert _settings(*WEB, "--username", "flag-u")["username"] == "flag-u"  # a flag wins


@pytest.fixture(autouse=True)
def _no_exported_credentials(monkeypatch):
    for name in [n for n in os.environ if n.startswith("DAST_")]:
        monkeypatch.delenv(name)


RECORDING = {"statements": [
    {"elementType": "ZestClientLaunch", "url": "https://example.com/login"},
    {"elementType": "ZestClientElementClick", "type": "id", "element": "user"},
    {"elementType": "ZestClientElementSendKeys", "type": "id", "element": "user", "value": "u"},
    {"elementType": "ZestClientElementSendKeys", "type": "id", "element": "pass", "value": "p"},
    {"elementType": "ZestClientElementClick", "type": "id", "element": "go"},
    {"elementType": "ZestClientElementSendKeys", "type": "id", "element": "otp", "value": "123456"},
]}


def test_recorded_login_with_totp():
    scan = WebScan("https://example.com", username="u", password="p", zest=RECORDING, totp_secret="ABC")
    assert scan.login_url == "https://example.com/login"
    assert [s["type"] for s in scan.steps] == ["USERNAME", "PASSWORD", "AUTO_STEPS", "WAIT", "TOTP_FIELD"]
    context = scan.login_plan()["env"]["contexts"][0]
    assert context["users"][0]["credentials"]["totp"]["secret"] == "${totpSecret}"


@pytest.mark.parametrize(
    "after_password, expected",
    [
        (["#loginButton"], ["AUTO_STEPS"]),
        (["form", "form > button", "body > div"], ["CLICK", "AUTO_STEPS", "CLICK"]),  # stray clicks are kept
        (["#pw", "form > input"], ["CLICK", "AUTO_STEPS"]),  # clicking back in the field is not the submit
        ([], ["AUTO_STEPS"]),
    ],
)
def test_the_scanner_submits_a_recorded_password_itself(after_password, expected):
    """Otherwise it presses Enter in the password field after the login page is gone, and fails a login that worked."""
    from aspm_cli.dast_runner.zest import _submit_with_auto_steps

    typed = [{"type": "USERNAME", "cssSelector": "#user"}, {"type": "PASSWORD", "cssSelector": "#pw"}]
    code = [{"type": "WAIT"}, {"type": "TOTP_FIELD", "cssSelector": "#otp"}, {"type": "CLICK", "cssSelector": "#otpButton"}]
    steps = [*typed, *({"type": "CLICK", "cssSelector": c} for c in after_password), *code]
    result = _submit_with_auto_steps(steps)
    assert [s["type"] for s in result] == ["USERNAME", "PASSWORD", *expected, "WAIT", "TOTP_FIELD", "CLICK"]
    assert result[-1] == code[-1]


def test_the_add_on_that_can_stop_a_scan_is_removed(tmp_path, monkeypatch):
    runner = importlib.import_module("aspm_cli.dast_runner.__main__")
    monkeypatch.setattr(runner, "ENGINE_ADDONS", str(tmp_path))
    for name in ("insights-alpha-0.7.0.zap", "reports-beta-0.46.0.zap"):
        (tmp_path / name).write_text("")
    runner.remove_insights()
    assert os.listdir(tmp_path) == ["reports-beta-0.46.0.zap"]


@pytest.mark.skipif(sys.platform == "win32", reason="the runner only runs in a Linux container")
@pytest.mark.parametrize("script, timeout, code, seen", [
    ("echo Automation plan 'succeeded!'; sleep 60 & wait", None, 0, ["Automation plan succeeded!\n"]),  # never exits
    ("sleep 60 & echo Job started; exit 3", None, 3, ["Job started\n"]),  # crashed, its browser still holds the output
    ("echo Job started; exit 3", None, 3, ["Job started\n"]),
    ("echo Job started; sleep 60", 1, None, ["Job started\n"]),
])
def test_an_engine_that_does_not_exit_is_stopped(monkeypatch, script, timeout, code, seen):
    monkeypatch.setattr(common, "EXIT_GRACE", 1)
    lines, start = [], time.monotonic()
    assert common.run_engine(["sh", "-c", script], lines.append, timeout) == code
    assert lines == seen and time.monotonic() - start < 20


def test_totp_without_a_recording_gets_its_own_steps():
    scan = WebScan("https://example.com", login_url="https://example.com/login", username="u", password="p", totp_secret="A")
    steps = scan.login_plan()["env"]["contexts"][0]["authentication"]["parameters"]["steps"]
    assert [s["type"] for s in steps] == ["AUTO_STEPS", "TOTP_FIELD", "RETURN"]


def test_api_scan_also_stops_the_rule_that_sends_put_and_delete(tmp_path, monkeypatch):
    monkeypatch.setattr(api_scan, "WORK_DIR", str(tmp_path))
    path = api_scan.ApiScan("https://example.com").create_apiscan_zap_config_yaml("https://example.com", "s")
    with open(path) as f:
        scan = next(j for j in yaml.safe_load(f)["jobs"] if j["type"] == "activeScan")
    assert 90028 in [r["id"] for r in scan["policyDefinition"]["rules"]]
    with pytest.raises(ValueError):  # the option that sent them is gone
        scanner_args("DAST", ["--scan-type", "api", "--target", "https://x.com", "--api-spec", "s.json", "--api-allow-unsafe"])


def test_login_verification_and_scan_as_user():
    scan = WebScan("https://example.com", profile="full", login_url="https://example.com/login", username="u",
                   password="p", logged_in_regex="hi", poll_url="https://example.com/me")
    verification = scan.login_plan()["env"]["contexts"][0]["authentication"]["verification"]
    assert (verification["method"], verification["loggedInRegex"]) == ("poll", "hi")
    jobs = scan.scan_plan({"authentication": {}, "sessionManagement": {}})["jobs"]
    assert [j["type"] for j in jobs] == [
        "passiveScan-config", "spider", "spiderAjax", "passiveScan-wait", "activeScan", "report", "report"]
    assert all(j["parameters"]["user"] == "dast-user" for j in jobs if j["type"] in ("spider", "spiderAjax", "activeScan"))


def test_login_retries_with_cookies_when_no_session_is_detected(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(web_scan, "WORK_DIR", str(tmp_path))
    monkeypatch.setattr(web_scan, "OUTPUT_DIR", str(tmp_path))
    scan = WebScan("https://example.com", login_url="https://example.com/login", username="u", password="p")
    methods = []

    def fake_run_plan(name, plan, timeout=None):
        methods.append(plan["env"]["contexts"][0]["sessionManagement"]["method"])
        items = [{"key": "auth.summary.auth", "passed": methods[-1] == "cookie"}, {"key": "auth.summary.verif", "passed": False}]
        shots = [{"steps": [{"description": "URL Accessed", "screenshot": "cG5n"}, {"screenshot": "cG5n"}, {}]}]
        (tmp_path / "login.json").write_text(
            json.dumps({"summaryItems": items, "afEnv": yaml.safe_dump(plan), "diagnostics": shots}))
        return 0

    monkeypatch.setattr(scan, "_run_plan", fake_run_plan)
    assert scan.login()["sessionManagement"] == {"method": "cookie"}
    assert methods == ["autodetect", "cookie"]
    assert "Session handling: cookie; logged-in check: autodetect ; not detected: verif" in capsys.readouterr().out
    assert sorted(p.name for p in tmp_path.glob("*.png")) == ["login-01.png", "login-02.png"]  # also when it passes


def test_hosts_the_app_uses_are_found():
    def found(target, *urls, **result):
        messages = [{"requestHeader": f"GET {u} HTTP/1.1\r\nHost: x"} for u in urls]
        return web_scan.linked_origins({**result, "diagnostics": [{"steps": [{"url": target, "messages": messages}, {}]}]}, target)

    app = "https://app.dev.example.com"
    assert found(app, f"{app}/a", "https://api.dev.example.com:443/v1", "https://cdn.test/x", "https://api.example.com/",
                 "https://evildev.example.com/") == ["https://api.dev.example.com"]
    assert found(app, domains=["ws.dev.example.com", app], domainsOutOfScope=["https://api.dev.example.com", "cdn.test"]) == [
        "https://api.dev.example.com", "https://ws.dev.example.com"]
    assert found("https://example.com", "https://api.example.com/") == ["https://api.example.com"]
    assert found("https://example.co.uk", "https://other.co.uk/", "https://api.example.co.uk/") == ["https://api.example.co.uk"]
    assert found("http://172.17.0.1:3000", "http://9.17.0.1/") == found("http://localhost", "http://a.test/") == []
    assert web_scan.linked_origins({}, app) == []


@pytest.mark.parametrize("profile", ["baseline", "standard"])
def test_hosts_the_app_uses_are_crawled_but_not_attacked(profile):
    scan = WebScan("https://app.example.com", profile=profile, include=["https://mine.example.com"],
                   login_url="https://app.example.com/login", username="u", password="p")
    scan.linked = ["https://api.example.com"]
    plan = scan.scan_plan({"authentication": {"method": "browser"}, "sessionManagement": {}})
    contexts = {c["name"]: c for c in plan["env"]["contexts"]}

    def covers(job, host):
        context = contexts[job["parameters"]["context"]]
        assert job["parameters"]["user"] in [u["name"] for u in context["users"]] and context["authentication"]
        return any(re.fullmatch(p, f"https://{host}.example.com/v1") for p in context["includePaths"])

    jobs = {j["type"]: j for j in plan["jobs"]}
    assert all(covers(jobs["spiderAjax"], h) and covers(jobs["spider"], h) for h in ("app", "mine", "api"))
    assert ("activeScan" in jobs) is (profile != "baseline")
    if "activeScan" in jobs:
        assert [covers(jobs["activeScan"], h) for h in ("app", "mine", "api")] == [True, True, False]


def test_login_requests_show_where_a_login_stops():
    def message(request, answer="HTTP/1.1 200 OK"):
        return {"requestHeader": f"{request} HTTP/1.1\r\nHost: x", "responseHeader": f"{answer}\r\nA: b" if answer else ""}

    steps = [
        {"id": 1, "description": "URL Accessed", "messages": [message("GET https://a.test/"), message("GET https://a.test/app.js")]},
        {"id": 2, "description": "Click", "messages": [
            message("POST https://api.a.test/mfa/verify?code=123456"), message("POST https://api.a.test/mfa/verify?code=123456"),
            message("GET https://api.a.test/me", "HTTP/1.1 403 Forbidden"), message("GET https://a.test/chunk.js", "HTTP/1.1 404 Not Found"),
            message("GET https://api.a.test/slow", ""), {}]},
        {"id": 3, "description": "Nothing asked"},
    ]
    assert web_scan.login_requests({"diagnostics": [{"steps": steps}]}) == [
        "[INFO] Login step 1 (URL Accessed): 200 GET https://a.test/",
        "[INFO] Login step 2 (Click): 200 POST https://api.a.test/mfa/verify; 403 GET https://api.a.test/me; "
        "404 GET https://a.test/chunk.js; no answer GET https://api.a.test/slow",
    ]
    assert web_scan.login_requests({}) == []


def test_image_messages_do_not_name_the_engine():
    from unittest import mock
    module = importlib.import_module("aspm_cli.utils.docker_pull")  # aspm_cli.utils.docker_pull is also a function
    failed = mock.Mock(returncode=1, stdout="", stderr="denied: ghcr.io/zaproxy/zaproxy")
    scanner = DASTScanner.__new__(DASTScanner)
    scanner.zap_image = "ghcr.io/zaproxy/zaproxy:weekly"
    with mock.patch.object(module.subprocess, "run", return_value=failed), \
            mock.patch.object(module, "Logger") as logger, pytest.raises(RuntimeError) as error:
        module.docker_pull(scanner.zap_image, mask=lambda t: scanner._scrub(t.replace(scanner.zap_image, "DAST scanner image")))
    shown = f"{logger.get_logger().mock_calls} {error.value}"
    assert "DAST scanner image" in shown and "zap" not in shown
    assert scanner._scrub("org.parosproxy.paros.Constant") == "org.dast.dast.Constant"


def test_report_does_not_name_the_engine():
    alert = {
        "name": "x", "riskcode": "0", "otherinfo": "ZAP attempted to connect", "reference": "<p>https://www.zaproxy.org/a</p><p>https://owasp.org</p>",
        "instances": [{"uri": "https://example.com/zapier/ZAP", "request-body": "zaproxy@example.com", "response-body": "our ZAP team"}],
    }
    masked = DASTScanner._mask_report({"@programName": "ZAP", "site": [{"@name": "https://example.com", "alerts": [alert]}]})
    assert masked["@programName"] == "DAST"
    out = masked["site"][0]["alerts"][0]
    assert (out["otherinfo"], out["reference"]) == ("DAST attempted to connect", "<p>https://owasp.org</p>")
    assert out["instances"] == [
        {"uri": "https://example.com/zapier/ZAP", "request-body": "dast@example.com", "response-body": "our ZAP team"}]


def test_scope_does_not_match_longer_names():
    scope = re.compile(common.scope_regexes(["https://example.com/app/*"], "https://example.com")[0])
    assert all(scope.fullmatch(f"https://example.com/app{rest}") for rest in ("", "/", "/x?y=1", "?a", "#/login"))
    assert not any(scope.fullmatch(u) for u in ("https://example.com/apple", "https://example.com.evil.test/app"))


@pytest.mark.parametrize("target, url, covered", [
    ("http://h:3000/#/home", "http://h:3000/rest/user", True),
    ("https://X.com", "https://x.com/a", True),
    ("https://x.com:443/app?tab=1", "https://x.com/app/b", True),
    ("https://x.com:8443", "https://x.com/a", False),
    ("https://app.example.ai", "https://app.example.ai", True),
    ("https://app.example.ai", "https://app.example.ai/logo.ai", False),
    ("https://x.com", "https://x.com/logout", False),
    ("https://x.com", "https://x.com/login?action=logout", False),
    ("https://x.com", "https://x.com/login?post_logout_redirect_uri=a", True),
    ("https://x.com", "https://x.com/account/Sign-Out?x=1", False),
    ("https://x.com", "https://x.com/doLogout", False),
    ("https://x.com", "https://x.com/catalog-offers/1", True),
    ("https://x.com", "https://x.com/blog-outline", True),
])
def test_what_a_login_scan_covers(target, url, covered):
    context = WebScan(target, login_url=f"{target}/login", username="u", password="p").scan_plan({"a": 1})["env"]["contexts"][0]
    matches = [any(re.fullmatch(p, url) for p in context[key]) for key in ("includePaths", "excludePaths")]
    assert (matches == [True, False]) is covered


@pytest.mark.parametrize("entry, target, url, matches", [
    ("/admin", "https://x.com", "https://x.com/admin/users?a=1", True),
    ("/admin/", "https://x.com:443", "https://x.com/admin", True),
    ("/admin", "https://x.com", "https://x.com/administrator", False),
    ("/admin", "https://x.com", "https://api.x.com/admin", True),  # a path is left out on every scanned host
    ("/admin", "https://x.com/app", "https://x.com/app/admin", True),
    ("/admin", "https://x.com/app", "https://x.com/admin", True),
    ("/admin/*", "https://x.com", "https://x.com/admin/a", True),
    ("/users/*/edit", "https://x.com", "https://x.com/users/7/edit", True),
    (".*/admin.*", "https://x.com", "https://x.com/v1/administrator", True),
    ("/admin.*|/billing.*", "https://x.com", "https://x.com/billing/a", True),
    ("(?i)/admin.*", "https://x.com", "https://x.com/ADMIN/a", True),
    (r"^/v\d+/admin", "https://x.com", "https://x.com/v2/admin/a", True),
    (r"https://x\.com/v\d", "https://x.com", "https://x.com/v2/a", True),
    ("/odata/$metadata", "https://x.com", "https://x.com/odata/$metadata", True),
    ("https://x.com/admin", "https://x.com", "https://x.com/admin/a", True),
    ("/", "https://x.com", "https://x.com/a", False),
])
def test_what_an_exclusion_matches(entry, target, url, matches):
    regexes = common.scope_regexes([entry], target, any_host=True)
    assert any(re.fullmatch(r, url) for r in regexes) is matches
    in_web_scan = WebScan(target, exclude=[entry]).scan_plan()["env"]["contexts"][0]["excludePaths"]
    assert any(re.fullmatch(r, url) for r in in_web_scan) is matches


def test_an_included_path_stays_on_the_target():
    regexes = common.scope_regexes(["/v2"], "https://x.com/app")
    assert [any(re.fullmatch(r, u) for r in regexes) for u in ("https://x.com/v2/a", "https://api.x.com/v2")] == [True, False]


@pytest.mark.parametrize("option, value, message", [
    ("--exclude-url", "admin", "starts with /"), ("--exclude-url", ".*(admin", "not a valid regular expression"),
    ("--include-url", "https://.*x.com", "must be a URL or a path")])
def test_scope_entries_that_would_match_nothing_are_refused(option, value, message):
    with pytest.raises(ValueError, match=message):
        _settings(*WEB, option, value)


def test_exclusions_follow_a_redirect(monkeypatch):
    response = mock.MagicMock(url="https://x.com/", history=[SimpleNamespace(url="http://x.com/")])
    response.__enter__.return_value = response
    monkeypatch.setattr(web_scan.requests, "get", lambda *a, **k: response)
    scan = WebScan("http://x.com", include=["/v2"], exclude=["http://X.com/admin", "/private", "https://[^/]+/old.*"])
    scan.follow_redirect()
    context = scan.scan_plan()["env"]["contexts"][0]
    assert any(re.fullmatch(r, "https://x.com/v2") for r in context["includePaths"])
    for path in ("admin", "private"):
        assert any(re.fullmatch(r, f"https://x.com/{path}") for r in context["excludePaths"])


@pytest.mark.parametrize("include, exclude", [([], ["/admin"]), (["/items", "/orders", "/users"], [])])
def test_the_prefix_probe_stays_in_scope(monkeypatch, include, exclude):
    asked = []
    monkeypatch.setattr(api_auth.requests, "get", lambda url, **k: asked.append(url) or SimpleNamespace(status_code=404))
    spec = {"paths": {p: {"get": {}} for p in ("/admin/a", "/admin/b", "/items", "/orders", "/users")}}
    in_scope = api_scan.ApiScan("https://x.com/v1", include=include, exclude=exclude)._in_scope("https://x.com/v1")
    api_auth.fix_path_prefix(spec, "https://x.com/v1", pause=0, in_scope=in_scope)
    assert sorted(asked) == [f"https://x.com/v1/{p}" for p in ("items", "orders", "users")]


def test_login_state_of_the_scan_is_printed(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(web_scan, "WORK_DIR", str(tmp_path))
    WebScan._print_login_state()  # no file: nothing to say
    stats = [{"key": "stats.auth.state.loggedout", "scope": "site", "site": "https://api.x.com", "value": 7},
             {"key": "stats.auth.success", "scope": "site", "site": "https://api.x.com", "value": 2},
             {"key": "stats.spider.started", "scope": "global", "value": 1}]
    (tmp_path / "scan-login.json").write_text(json.dumps({"statistics": stats}))
    WebScan._print_login_state()
    assert capsys.readouterr().out == "[INFO] Login state during the scan, https://api.x.com: logged out 7, logins 2\n"
    templates = [[j["parameters"].get("template") for j in WebScan("https://x.com").scan_plan(context)["jobs"] if j["type"] == "report"]
                 for context in (None, {"a": 1})]
    assert templates == [["traditional-json-plus"], ["traditional-json-plus", "auth-report-json"]]


def test_logout_is_only_left_out_with_a_login():
    paths = WebScan("https://x.com").scan_plan()["env"]["contexts"][0]["excludePaths"]
    assert not any(re.fullmatch(p, "https://x.com/logout") for p in paths)


@pytest.mark.parametrize("hops, added, warns", [
    (["https://example.com/app"], [], False),
    (["http://example.com/app", "https://example.com/app", "https://www.example.com/app/"],
     ["https://example.com/app", "https://www.example.com/app"], False),
    (["http://example.com/app", "https://other.test/"], [], True),
    (["http://localhost:3000", "http://localhost:8080/realms/x/login"], [], True),  # a sign-in server on another port
])
def test_redirects_of_the_same_site_are_scanned(monkeypatch, capsys, hops, added, warns):
    response = mock.MagicMock(url=hops[-1], history=[SimpleNamespace(url=u) for u in hops[:-1]])
    response.__enter__.return_value = response
    monkeypatch.setattr(web_scan.requests, "get", lambda *a, **k: response)
    scan = WebScan(hops[0])
    scan.follow_redirect()
    assert scan.include == added
    assert ("[WARN] " in capsys.readouterr().out) is warns


def test_target_that_does_not_answer_is_left_to_the_scan(monkeypatch):
    monkeypatch.setattr(web_scan.requests, "get", mock.Mock(side_effect=web_scan.requests.ConnectionError))
    scan = WebScan("http://example.com")
    scan.follow_redirect()
    assert scan.include == []


def test_refused_operations():
    get = {"get": {}}
    spec = {"security": [{"b": []}], "paths": {"/a": get, "/b": get, "/health": {"get": {"security": []}}}}
    seen = [("GET", "/a", 401), ("GET", "/b", 403), ("GET", "/health", 200)]
    assert api_auth.refused_operations(spec, seen) == (2, 0, 2, 1)
    assert api_auth.refused_operations(spec, [*seen, ("GET", "/a", 200)]) == (1, 1, 2, 0)
    assert api_auth.refused_operations({"paths": spec["paths"]}, seen) == (2, 1, 3, 1)  # the spec does not say what needs a login
    assert api_auth.refused_operations(spec, [*seen, ("GET", "/a", 500)]) == (2, 0, 2, 1)  # an attack's answer changes nothing
    assert api_auth.refused_operations(spec, [("GET", "/a", 404), ("GET", "/a", 401)]) == (0, 0, 1, 0)
    assert api_auth.refused_operations(spec, []) == (0, 0, 0, 0)


@pytest.mark.parametrize("statuses, minutes, outcome", [
    ((401, 401), None, "refused"), ((401, 401, 200), None, "warns"), ((403, 401), None, "warns"), ((200, 200), "0", "clean")])
def test_api_scan_with_a_refused_credential(tmp_path, monkeypatch, capsys, statuses, minutes, outcome):
    monkeypatch.setattr(api_scan, "WORK_DIR", str(tmp_path))
    monkeypatch.setenv("DAST_API_HARVEST_IDS", "0")
    if minutes:
        monkeypatch.setenv("DAST_API_MAX_SCAN_MINS", minutes)
    waits = []

    def engine(config, login, max_wait, on_token, on_line, on_done, *a, **k):
        waits.append(max_wait)
        on_done(mock.Mock(requests_seen=lambda: [("GET", f"/p{i}", s) for i, s in enumerate(statuses)]))
        (tmp_path / "zap-report.json").write_text("{}")
        return {}

    finished = mock.Mock()
    monkeypatch.setattr(api_scan, "run_plan_with_token_refresh", engine)
    monkeypatch.setattr(api_scan, "finish_report", finished)
    spec = {"openapi": "3.0.0", "info": {"title": "x", "version": "1"},
            "components": {"securitySchemes": {"b": {"type": "http", "scheme": "bearer"}}}, "security": [{"b": []}],
            "paths": {f"/p{i}": {"get": {"responses": {"200": {"description": "ok"}}}} for i in range(len(statuses))}}
    scan = api_scan.ApiScan("http://127.0.0.1:9", spec_text=json.dumps(spec), password="token", login_url="http://127.0.0.1:9/login")
    if outcome == "refused":
        with pytest.raises(ModuleException, match="refused the credential"):
            scan.run()
    else:
        scan.run()
    assert finished.called is (outcome != "refused")
    assert ("API operations answered only" in capsys.readouterr().out) is (outcome == "warns")
    assert waits == [float("inf") if minutes else 40 * 60]


def test_login_token_is_found_at_any_depth():
    nested = {"csrfToken": "c", "data": {"accessToken": "real"}}
    assert api_auth._find_token(nested, (None, *api_auth.TOKEN_KEYS)) == ("real", "accessToken")
    assert api_auth._find_token({"token": "t", "data": {"mine": "m"}}, ("mine", *api_auth.TOKEN_KEYS)) == ("m", "mine")
    assert api_auth._find_token({"token": "t", "user": {"access_token": "x"}}, (None, *api_auth.TOKEN_KEYS)) == ("t", "token")
    assert api_auth._find_token({"csrfToken": "c"}, (None, *api_auth.TOKEN_KEYS)) == (None, None)
    top = {"authToken": "real", "user": {"token": "push"}}  # a token of the response itself beats one inside it
    assert api_auth._find_token(top, (None, *api_auth.TOKEN_KEYS)) == ("real", "authToken")
    assert common.normal_url("https://Admin:PaSS@Example.com:443/App") == "https://Admin:PaSS@example.com/App"


@pytest.mark.parametrize("codes, wait", [(["123 456"], False), (["123-456"], False), (list("123456"), True), (["123456"], False)])
def test_recorded_codes_are_recognised(codes, wait):
    def typed(element, value):
        return {"elementType": "ZestClientElementSendKeys", "type": "id", "element": element, "value": value}

    statements = [{"elementType": "ZestClientLaunch", "url": "https://x.com/login"}, typed("user", "u"), typed("pw", "p")]
    for i, code in enumerate(codes):
        statements += [typed(f"code{i}", code), *([{"elementType": "ZestClientWaitForMsec", "value": 10}] if wait else [])]
    recording, user, password, has_code = zest.take_credentials({"statements": statements})
    assert (user, password, has_code) == ("u", "p", True)
    steps = zest.ZestLogin("u", "p", None, "SECRET").zest_to_steps(recording)
    assert [s["type"] for s in steps].count("TOTP_FIELD") == 1
    assert "CUSTOM_FIELD" not in [s["type"] for s in steps]


@pytest.mark.parametrize("elements, given", [
    (("org", "email", "password", "passcode"), (None, None)),  # the password field is named
    (("f1", "f2", "f3", "f4"), ("bob", "S3cret")),  # fields named by position: the given login tells which they are
])
def test_a_field_before_the_username_stays_as_recorded(elements, given):
    statements = [{"elementType": "ZestClientElementSendKeys", "type": "id", "element": e, "value": v}
                  for e, v in zip(elements, ("acme", "bob", "S3cret", "123456"))]
    recording, user, password, has_code = zest.take_credentials({"statements": statements}, *given)
    assert (user, password, has_code) == ("bob", "S3cret", True)
    assert [s["value"] for s in recording["statements"]] == ["acme", "{dastUser}", "{dastPass}", "123456"]


def test_api_login_is_not_guessed_wrongly():
    key_only = {"security": [{"k": []}], "paths": {"/a": {"get": {}}},
                "components": {"securitySchemes": {"k": {"type": "apiKey", "in": "header", "name": "X-Key"}}}}
    assert api_auth.choose_auth(key_only, "https://x.com")["mode"] == "login"  # a username was given: no API key
    assert api_auth.choose_auth(key_only, "https://x.com", token_only=True)["header"] == "X-Key"
    answer = {"deviceToken": "d", "pushToken": "p", "authToken": "real"}
    assert api_auth._find_token(answer, (None, *api_auth.TOKEN_KEYS)) == ("real", "authToken")
    regex = api_auth.bearer_url_regex("https://api.example.com", "/v2")
    urls = ("https://api.example.com/v1/a", "https://api.example.com", "https://api.example.com.evil.io/v1", "https://api.example.com/v2/a")
    assert [bool(re.match(regex, u)) for u in urls] == [True, True, False, False]


def test_spec_values_are_read_as_written(tmp_path):
    tabs = tmp_path / "tabs.json"
    tabs.write_text('{\n\t"paths": {"/a": {}}\n}')
    assert api_auth.load_spec(str(tabs)) == {"paths": {"/a": {}}}
    words = tmp_path / "words.yaml"
    words.write_text("paths: {/a: {get: {parameters: [{name: m, schema: {enum: [on, off, yes, no], default: true}}]}}}")
    schema = api_auth.load_spec(str(words))["paths"]["/a"]["get"]["parameters"][0]["schema"]
    assert schema == {"enum": ["on", "off", "yes", "no"], "default": True}
    body = {"schema": {"type": "object"}, "example": {"name": "n", "default": "dark", "minimum": 3},
            "examples": {"one": {"value": {"format": "email"}}}}
    spec = {"paths": {"/a": {"post": {"requestBody": {"content": {"application/json": body}}}}}}
    before = json.dumps(body["example"]) + json.dumps(body["examples"])
    api_auth.fill_uuid_examples(spec)
    assert json.dumps(body["example"]) + json.dumps(body["examples"]) == before


def test_a_long_password_is_removed_from_every_field():
    alert = {"uri": "https://x/?p=LongS3cret!", "evidence": "LongS3cret!", "otherinfo": "pw", "request-body": "pw"}
    assert common._redact(alert, ["LongS3cret!", "pw"]) == {
        "uri": "https://x/?p=[REDACTED]", "evidence": "[REDACTED]", "otherinfo": "pw", "request-body": "[REDACTED]"}


def test_hosts_of_other_customers_are_not_linked():
    steps = [{"url": "https://chat-widget.herokuapp.com/w.js", "messages": []}]
    assert web_scan.linked_origins({"diagnostics": [{"steps": steps}]}, "https://shop.herokuapp.com") == []
    scan = WebScan("https://shop.herokuapp.com", login_url="https://shop.herokuapp.com/login", username="u", password="p")
    include = scan.login_plan()["env"]["contexts"][0]["includePaths"]
    assert not any(re.fullmatch(r, "https://chat-widget.herokuapp.com/w.js") for r in include)
    own = WebScan("https://app.example.com", login_url="https://app.example.com/login", username="u", password="p")
    assert any(re.fullmatch(r, "https://api.example.com/v1") for r in own.login_plan()["env"]["contexts"][0]["includePaths"])


def test_report_keeps_scanned_sites_and_drops_credentials(tmp_path, monkeypatch):
    monkeypatch.setattr(common, "RESULT_FILE", str(tmp_path / "results.json"))
    source = tmp_path / "report.json"
    alert = {"name": "x", "instances": [{"request-body": "password=s3cret%2FPass", "request-header": "Cookie: sid=abc"}]}
    source.write_text(json.dumps({"site": [
        {"@name": "https://example.com", "alerts": [alert, {"name": "ZAP is Out of Date"}]},
        {"@name": "https://cdn.test", "alerts": [alert]},
    ]}))
    common.finish_report(str(source), ["https://example.com:443/app"], ["s3cret/Pass"], authenticated=True)
    text = (tmp_path / "results.json").read_text()
    assert [len(s["alerts"]) for s in json.loads(text)["site"]] == [1]
    assert "s3cret" not in text and "abc" not in text
    with pytest.raises(ModuleException):
        common.finish_report(str(source), ["https://other.test"])


def test_failed_scan_does_not_reuse_a_leftover_report_and_says_why():
    scanner = DASTScanner("zap-baseline.py -t https://example.com", "HIGH")
    result, _, files, logger = _run(
        scanner, stdout="failed to access URL", returncode=3, leftover={"site": []}
    )
    assert result == (1, None)
    assert files == []
    assert "failed to access URL" in logger.get_logger().error.call_args[0][0]


def test_target_containing_help_is_still_evaluated():
    scanner = DASTScanner("zap-baseline.py -t https://example.com/get-help", "HIGH")
    report = {"site": [{"alerts": [{"riskcode": "3", "name": "caf\u00e9 \u0410"}]}]}
    result, _, _, _ = _run(scanner, report=report, stdout="done")
    assert result == (1, "results.json")
