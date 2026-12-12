"""The secret scan must never report a scan that did not happen as "no secrets", and a Gitleaks
report must name the repository it came from."""
import json
import os
import subprocess

import pytest

from aspm_cli.scan import secret as secret_module
from aspm_cli.scan.secret import GITLEAKS_FOUND, TRUFFLEHOG_FOUND, SecretScanner
from aspm_cli.scanners.secret_scanner import SecretScanner as RegisteredScanner
from aspm_cli.utils import scan_runner
from aspm_cli.utils.git_info import GitInfo
from aspm_cli.utils.secret_prepare import normalize_repo_url, prepare_secret_sarif, secret_asset_identity, write_report

REPO = "https://github.com/acme/api.git"
FINDING = json.dumps({"SourceMetadata": {"Data": {"Git": {"repository": REPO, "file": "app.py"}}}}) + "\n"
DONE = json.dumps({"level": "info-0", "msg": "finished scanning", "chunks": 3})
NOTHING_READ = json.dumps({"level": "info-0", "msg": "finished scanning", "chunks": 0})
SCAN_ERROR = json.dumps({"level": "error", "msg": "encountered errors during scan",
                         "errors": ["fatal: repository does not exist"]})


def sarif(*uris, **run):
    return {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "gitleaks"}}, **run, "results": [
        {"ruleId": "github-pat",
         "message": {"text": f"github-pat has detected secret for file {uri} at commit {'a' * 40}."},
         "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri}}}]} for uri in uris]}]}


class Tool:
    """Stands in for the scanner process."""

    def __init__(self):
        self.returncode, self.stdout, self.stderr, self.report = 0, "", "", None
        self.cmd = None

    def __call__(self, cmd, **kwargs):
        self.cmd = cmd
        if self.report is not None:
            with open("results.json", "w", encoding="utf-8") as handle:
                handle.write(self.report if isinstance(self.report, str) else json.dumps(self.report))
        return subprocess.CompletedProcess(cmd, self.returncode, self.stdout, self.stderr)


class Log(list):
    """Collects messages by level; the CLI's own logger does not propagate to caplog."""

    def __getattr__(self, level):
        return lambda message: self.append((level, str(message)))

    def at(self, level):
        return " ".join(message for name, message in self if name == level)


@pytest.fixture
def log(monkeypatch):
    messages = Log()
    monkeypatch.setattr(secret_module.Logger, "get_logger", staticmethod(lambda: messages))
    return messages


@pytest.fixture
def git(monkeypatch):
    """Answers of the git commands the scan asks, keyed by their last argument."""
    answers = {"--show-toplevel": None, "--is-shallow-repository": "false"}
    monkeypatch.setattr(GitInfo, "_run_git_command", staticmethod(lambda parts: answers.get(parts[-1])))
    return answers


@pytest.fixture
def tool(monkeypatch, tmp_path, git, log):
    fake = Tool()
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(secret_module.subprocess, "run", fake)
    monkeypatch.setattr(secret_module.ToolManager, "get_path", staticmethod(lambda name: name))
    return fake


def trufflehog(command="git file://.", **options):
    return SecretScanner(command, engine="trufflehog", **options).run()


def gitleaks(command="detect --source .", **options):
    return SecretScanner(command, engine="gitleaks", **{"repo_url": REPO, "repo_branch": "main", **options}).run()


def option(cmd, name):
    return cmd[cmd.index(name) + 1]


# ---------------------------------------------------------------- TruffleHog outcomes
def test_trufflehog_secrets_are_returned_for_upload(tool):
    tool.returncode, tool.stdout, tool.stderr = TRUFFLEHOG_FOUND, FINDING, DONE
    assert trufflehog() == (TRUFFLEHOG_FOUND, "results.jsonl")
    with open("results.jsonl", encoding="utf-8") as handle:
        assert handle.read() == FINDING


@pytest.mark.parametrize("command, warned", [("filesystem .", True), ("git file://.", False)])
def test_filesystem_results_that_will_not_show_up_are_warned_about(tool, log, command, warned):
    tool.returncode, tool.stdout, tool.stderr = TRUFFLEHOG_FOUND, FINDING, DONE
    assert trufflehog(command) == (TRUFFLEHOG_FOUND, "results.jsonl")
    assert ("--no-git" in log.at("warning")) is warned


def test_trufflehog_clean_scan_uploads_nothing(tool, log):
    tool.stderr = DONE
    assert trufflehog() == (0, None)
    assert "No secrets found" in log.at("info")
    assert not log.at("warning")


@pytest.mark.parametrize("code", [1, 125, 126])
def test_a_failed_trufflehog_run_is_not_a_clean_scan(tool, log, code):
    tool.returncode, tool.stderr = code, "unknown long flag '--bogus'"
    assert trufflehog() == (1, None)
    assert f"exit code {code}" in log.at("error")
    assert "--bogus" in log.at("error")
    assert "No secrets found" not in log.at("info")


def test_trufflehog_that_could_not_read_the_repository_failed_despite_exit_code_0(tool, log):
    tool.stderr = f"{SCAN_ERROR}\n{NOTHING_READ}"
    assert trufflehog() == (1, None)
    assert "repository does not exist" in log.at("error")
    assert "No secrets found" not in log.at("info")


def test_trufflehog_errors_next_to_findings_keep_the_findings(tool, log):
    tool.returncode, tool.stdout, tool.stderr = TRUFFLEHOG_FOUND, FINDING, SCAN_ERROR
    assert trufflehog() == (TRUFFLEHOG_FOUND, "results.jsonl")
    assert "incomplete" in log.at("warning")


def test_secrets_found_before_trufflehog_failed_are_kept(tool, log):
    tool.returncode, tool.stdout, tool.stderr = 1, FINDING, "killed"
    assert trufflehog() == (1, "results.jsonl")
    assert "stopped early" in log.at("warning")


def test_trufflehog_that_read_nothing_is_warned_about(tool, log):
    tool.stderr = NOTHING_READ
    trufflehog()
    assert "read no content" in log.at("warning")
    assert "No secrets found" not in log.at("info")


def test_an_incremental_scan_may_read_nothing(tool, log):
    tool.stderr = NOTHING_READ
    trufflehog(changed_files=["a.py"], diff_range="abc..HEAD")
    assert not log.at("warning")


def test_scanner_log_is_not_shown_as_an_error_when_the_scan_worked(tool, log):
    tool.stderr = DONE
    trufflehog()
    assert not log.at("error")


# ---------------------------------------------------------------- TruffleHog target
@pytest.mark.parametrize("command", ["git file://.", "git https://github.com/acme/other.git", "filesystem ."])
def test_trufflehog_targets_are_kept(tool, git, tmp_path, monkeypatch, command):
    (tmp_path / "svc").mkdir()
    monkeypatch.chdir(tmp_path / "svc")
    git["--show-toplevel"] = str(tmp_path)
    trufflehog(command)
    assert tool.cmd[1:3] == command.split()


# ---------------------------------------------------------------- Gitleaks outcomes
def test_gitleaks_leaks_are_returned_for_upload(tool):
    tool.returncode, tool.report = GITLEAKS_FOUND, sarif("app.py")
    assert gitleaks() == (1, "results.json")  # 1 is gitleaks' own exit code for leaks


def test_gitleaks_leaks_exit_with_the_code_the_user_asked_for(tool):
    tool.returncode, tool.report = GITLEAKS_FOUND, sarif("app.py")
    assert gitleaks("detect --source . --exit-code 0")[0] == 0
    assert gitleaks("detect --source . --exit-code=7")[0] == 7
    assert tool.cmd.count("--exit-code") == 1


def test_gitleaks_clean_scan_is_uploaded(tool):
    tool.report = sarif()
    assert gitleaks() == (0, "results.json")


@pytest.mark.parametrize("report", [None, sarif()])
def test_a_failed_gitleaks_run_is_never_uploaded(tool, report):
    tool.returncode, tool.report = 1, report  # it also writes an empty report when git fails
    assert gitleaks() == (1, None)


def test_secrets_found_before_gitleaks_failed_are_kept(tool, log):
    # git breaking off part-way through the history: exit code 1, and a report of what it read
    tool.returncode, tool.report, tool.stderr = 1, sarif("app.py"), "fatal: unable to read"
    assert gitleaks("detect --source . --exit-code 0") == (1, "results.json")
    assert asset_names(uploaded_report()) == ["https://github.com/acme/api:main"]
    assert "unable to read" in log.at("error")
    assert "stopped early" in log.at("warning")


@pytest.mark.parametrize("report", [None, "", "not json", "[]", "{}"])
def test_gitleaks_without_a_readable_report_failed(tool, report):
    tool.report = report
    assert gitleaks() == (1, None)


def test_a_leftover_report_is_not_mistaken_for_this_scans(tool, tmp_path):
    (tmp_path / "results.json").write_text(json.dumps(sarif("old.py")), encoding="utf-8")
    assert gitleaks() == (1, None)


@pytest.mark.parametrize("command", [
    "detect --source .",
    "detect --source . --report-format json --report-path out.json",
    "detect --source . -f=csv -r=out.csv",
])
def test_gitleaks_always_writes_the_report_that_is_uploaded(tool, command):
    tool.report = sarif()
    gitleaks(command)
    assert option(tool.cmd, "--report-format") == "sarif"
    assert option(tool.cmd, "--report-path") == "results.json"
    assert not {"json", "out.json", "-f=csv", "-r=out.csv"} & set(tool.cmd)


def test_other_gitleaks_options_are_kept(tool):
    tool.report = sarif()
    gitleaks("detect --source . --no-git --config rules.toml --redact")
    assert tool.cmd[1:7] == ["detect", "--source", ".", "--no-git", "--config", "rules.toml"]
    assert "--redact" in tool.cmd


@pytest.mark.parametrize("command", ["pipeline", "scan"])
@pytest.mark.parametrize("engine", ["trufflehog", "gitleaks"])
@pytest.mark.parametrize("softfail", [False, True])
def test_a_failed_secret_scan_follows_softfail(tool, monkeypatch, command, engine, softfail):
    from aspm_cli import cli

    tool.returncode = 1
    monkeypatch.delenv("SOFT_FAIL", raising=False)
    monkeypatch.setattr(scan_runner, "upload_results", lambda *a, **k: pytest.fail("uploaded a failed scan"))
    options = ["--endpoint", "e.example.com", "--label", "L", "--token", "t"] + ["--softfail"] * softfail
    if command == "pipeline":
        argv = ["pipeline", "--scans", "secret", "--secret-engine", engine, "--secret-command", "detect", *options]
    else:
        argv = ["scan", *options, "secret", "--engine", engine, "--command", "detect"]
    monkeypatch.setattr("sys.argv", ["accuknox-aspm-scanner", *argv])
    try:
        cli.main()
        code = 0
    except SystemExit as exc:
        code = exc.code or 0
    assert code == (0 if softfail else 1)


# ---------------------------------------------------------------- shallow checkouts
@pytest.mark.parametrize("scan", [trufflehog, gitleaks])
def test_a_shallow_checkout_is_warned_about(tool, git, log, scan):
    git["--is-shallow-repository"] = "true"
    tool.report, tool.stderr = sarif(), DONE
    scan()
    assert "shallow checkout" in log.at("warning")


@pytest.mark.parametrize("scan, command", [(trufflehog, "filesystem ."), (gitleaks, "detect --source . --no-git"),
                                           (gitleaks, "dir .")])
def test_a_scan_of_files_does_not_depend_on_the_history(tool, git, log, scan, command):
    git["--is-shallow-repository"] = "true"
    tool.report, tool.stderr = sarif(), DONE
    scan(command)
    assert "shallow checkout" not in log.at("warning")


# ---------------------------------------------------------------- Gitleaks asset name
def uploaded_report():
    with open("results.json", encoding="utf-8") as handle:
        return json.load(handle)


def asset_names(report):
    return [(i.get("workingDirectory") or {}).get("uri") for run in report["runs"] for i in run.get("invocations") or []]


def test_the_report_names_the_repository_and_branch(tool):
    tool.report = sarif("app.py")
    gitleaks()
    assert asset_names(uploaded_report()) == ["https://github.com/acme/api:main"]


def test_a_clean_report_names_the_repository_too(tool):
    tool.report = sarif()
    gitleaks()
    assert asset_names(uploaded_report()) == ["https://github.com/acme/api:main"]


def test_an_unknown_repository_is_warned_about(tool, log):
    tool.report = sarif("app.py")
    gitleaks(repo_url=None)
    assert asset_names(uploaded_report()) == []
    assert "ACCUKNOX_REPO_URL" in log.at("warning")


def test_a_name_already_in_the_report_is_kept(tool):
    tool.report = sarif("app.py", invocations=[{"executionSuccessful": True, "workingDirectory": {"uri": "mine"}}])
    gitleaks()
    assert asset_names(uploaded_report()) == ["mine"]


@pytest.mark.parametrize("invocations", [None, [], [None], [{"exitCode": 1}]])
def test_an_unnamed_invocation_is_completed(tool, invocations):
    tool.report = sarif("app.py", invocations=invocations)
    gitleaks()
    assert asset_names(uploaded_report())[0] == "https://github.com/acme/api:main"


def test_the_scanner_passes_the_detected_repository(monkeypatch, tool):
    monkeypatch.setenv("ACCUKNOX_REPO_URL", REPO)
    monkeypatch.setenv("ACCUKNOX_BRANCH", "release/1")
    tool.report = sarif("app.py")
    args = scan_runner.scanner_args("SECRET", ["--engine", "gitleaks", "--command", "detect --source ."])
    RegisteredScanner().run_scan(args)
    assert asset_names(uploaded_report()) == ["https://github.com/acme/api:release/1"]

    flags = ["--engine", "gitleaks", "--command", "detect", "--repo-url", "https://gitlab.com/g/p", "--repo-branch", "dev"]
    RegisteredScanner().run_scan(scan_runner.scanner_args("SECRET", flags))
    assert asset_names(uploaded_report()) == ["https://gitlab.com/g/p:dev"]


@pytest.mark.parametrize("url", [
    "https://github.com/acme/api", "https://github.com/acme/api.git", "https://github.com/acme/api/",
    "https://user:token@github.com/acme/api.git", "git@github.com:acme/api.git",
    "ssh://git@github.com:22/acme/api.git", "git://github.com/acme/api.git", "github.com/acme/api",
])
def test_one_repository_has_one_name(url):
    assert normalize_repo_url(url) == "https://github.com/acme/api"


def test_a_web_port_is_part_of_the_name():
    assert normalize_repo_url("https://git.acme.com:8443/g/p.git") == "https://git.acme.com:8443/g/p"


@pytest.mark.parametrize("repo, branch, expected", [
    ("https://github.com/acme/api", "main", "https://github.com/acme/api:main"),
    ("https://github.com/acme/api", "HEAD", "https://github.com/acme/api"),  # detached: not a branch
    ("https://github.com/acme/api", None, "https://github.com/acme/api"),
    (None, "main", ""),
    ("", "main", ""),
])
def test_asset_identity(repo, branch, expected):
    assert secret_asset_identity(repo, branch) == expected


# ---------------------------------------------------------------- a finding is the same one on every run
def write(path, report):
    path.write_text(json.dumps(report), encoding="utf-8")
    return str(path)


def findings(path):
    with open(path, encoding="utf-8") as handle:
        return [(r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"], r["message"]["text"])
                for run in json.load(handle)["runs"] for r in run["results"]]


def test_the_commit_does_not_make_a_finding_a_new_one(tmp_path):
    path = write(tmp_path / "r.json", sarif("app.py"))
    assert prepare_secret_sarif(path, "asset") == 1
    assert findings(path) == [("app.py", "github-pat has detected secret for file app.py.")]


def test_paths_start_at_the_repository(tmp_path, monkeypatch):
    (tmp_path / "svc").mkdir()
    monkeypatch.chdir(tmp_path / "svc")
    absolute = os.path.join(str(tmp_path), "svc", "a.py")
    path = write(tmp_path / "r.json", sarif("b.py", absolute))
    prepare_secret_sarif(path, "asset", str(tmp_path), no_git=True)
    assert findings(path) == [(f"svc/{n}.py", f"github-pat has detected secret for file svc/{n}.py.") for n in "ba"]


def test_git_mode_paths_already_start_at_the_repository(tmp_path, monkeypatch):
    (tmp_path / "svc").mkdir()
    monkeypatch.chdir(tmp_path / "svc")
    path = write(tmp_path / "r.json", sarif("app.py"))
    prepare_secret_sarif(path, "asset", str(tmp_path))
    assert findings(path)[0][0] == "app.py"


def test_a_path_outside_the_repository_is_kept(tmp_path, monkeypatch):
    (tmp_path / "repo").mkdir()
    monkeypatch.chdir(tmp_path / "repo")
    path = write(tmp_path / "r.json", sarif("../other/app.py"))
    prepare_secret_sarif(path, "asset", str(tmp_path / "repo"), no_git=True)
    assert findings(path)[0][0] == "../other/app.py"


def test_a_report_owned_by_the_container_user_is_replaced(tmp_path, monkeypatch):
    path = tmp_path / "results.json"
    path.write_text("old", encoding="utf-8")
    real_open = open

    def owned_by_root(name, mode="r", **kwargs):
        if mode == "w" and path.exists():
            raise PermissionError(name)
        return real_open(name, mode, **kwargs)

    monkeypatch.setattr("builtins.open", owned_by_root)
    write_report(str(path), "new")
    assert path.read_text(encoding="utf-8") == "new"


# ---------------------------------------------------------------- finding the checkout
def test_a_checkout_owned_by_another_user_is_still_a_checkout(tmp_path, monkeypatch, git):
    (tmp_path / ".git").mkdir()
    (tmp_path / "svc").mkdir()
    monkeypatch.chdir(tmp_path / "svc")
    monkeypatch.setattr("aspm_cli.utils.git_info.shutil.which", lambda name: "/usr/bin/git")
    assert os.path.realpath(GitInfo.get_root()) == os.path.realpath(tmp_path)

    monkeypatch.setattr("aspm_cli.utils.git_info.shutil.which", lambda name: None)
    assert GitInfo.get_root() is None  # nothing could read it
