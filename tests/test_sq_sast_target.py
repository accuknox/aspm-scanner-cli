import sys
import types

import pytest

from aspm_cli.scan.sq_sast import SQSASTScanner
from aspm_cli.utils.config import ConfigValidator
from aspm_cli.utils.sonar_target import parse_project_url, resolve_sonar_target

SONAR_ENV = ("SONAR_TOKEN", "SQ_AUTH_TOKEN", "SONAR_HOST_URL", "SQ_URL", "SONAR_ORGANIZATION", "SQ_ORG")


@pytest.fixture(autouse=True)
def clean_env(monkeypatch):
    for name in SONAR_ENV:
        monkeypatch.delenv(name, raising=False)


@pytest.mark.parametrize("url, host, key", [
    ("https://sonar.example.com/dashboard?id=BUILD_APP-DATA-DISPLAY-PACKAGE",
     "https://sonar.example.com", "BUILD_APP-DATA-DISPLAY-PACKAGE"),
    ("https://sonar.example.com/dashboard?id=com.example.app.common%3Aapp-commons&branch=main",
     "https://sonar.example.com", "com.example.app.common:app-commons"),
    ("https://example.com/sonar/project/overview?id=KEY", "https://example.com/sonar", "KEY"),
    ("https://example.com:9000/security_hotspots?id=KEY&branch=dev", "https://example.com:9000", "KEY"),
    ("http://10.0.0.5:9000/project/issues?id=KEY&resolved=false", "http://10.0.0.5:9000", "KEY"),
])
def test_parse_project_url(url, host, key):
    assert parse_project_url(url)[:2] == (host, key)


@pytest.mark.parametrize("url", [
    "https://sonar.example.com/dashboard",          # no id
    "https://sonar.example.com/projects",           # project list, not a project
    "ftp://sonar.example.com/dashboard?id=KEY",
])
def test_parse_project_url_rejects(url):
    with pytest.raises(ValueError):
        parse_project_url(url)


def test_project_url_needs_only_token(monkeypatch):
    monkeypatch.setenv("SONAR_TOKEN", "squ_x")
    t = resolve_sonar_target("https://sonar.example.com/dashboard?id=P1", None)
    assert (t.project_key, t.host_url, t.token, t.missing()) == ("P1", "https://sonar.example.com", "squ_x", [])


def test_project_key_takes_host_from_env(monkeypatch):
    monkeypatch.setenv("SONAR_TOKEN", "squ_x")
    monkeypatch.setenv("SONAR_HOST_URL", "https://sonar.example.com/")
    t = resolve_sonar_target("P1", "")
    assert (t.project_key, t.host_url, t.missing()) == ("P1", "https://sonar.example.com", [])


def test_project_key_without_host_reports_missing(monkeypatch):
    monkeypatch.setenv("SONAR_TOKEN", "squ_x")
    missing = resolve_sonar_target("P1", "").missing()
    assert len(missing) == 1 and "SONAR_HOST_URL" in missing[0]


def test_project_overrides_command_and_command_overrides_env(monkeypatch):
    monkeypatch.setenv("SONAR_TOKEN", "env_tok")
    cmd = "-Dsonar.projectKey=OLD -Dsonar.host.url=https://old.example -Dsonar.token=cmd_tok"
    t = resolve_sonar_target("https://new.example/dashboard?id=NEW", cmd)
    assert (t.project_key, t.host_url, t.token) == ("NEW", "https://new.example", "cmd_tok")


def test_command_only_still_works():
    cmd = "-Dsonar.projectKey=K -Dsonar.host.url=https://h -Dsonar.token=t -Dsonar.organization=o"
    t = resolve_sonar_target(None, cmd)
    assert (t.project_key, t.host_url, t.token, t.organization) == ("K", "https://h", "t", "o")


def _validate(**kw):
    args = dict(skip_sonar_scan=False, command="", container_mode=False, repo_url=None, branch=None,
                commit_sha=None, pipeline_url=None, severity="HIGH")
    args.update(kw)
    project = args.pop("project", None)
    validator = ConfigValidator.__new__(ConfigValidator)  # method needs no validator state
    validator.validate_sq_sast_scan(*args.values(), project=project)


def test_validation_accepts_project_url_alone(monkeypatch):
    monkeypatch.setenv("SONAR_TOKEN", "squ_x")
    _validate(project="https://sonar.example.com/dashboard?id=P1")


def test_validation_rejects_missing_token():
    with pytest.raises(ValueError, match="SONAR_TOKEN"):
        _validate(project="https://sonar.example.com/dashboard?id=P1")


def test_validation_rejects_nothing_given(monkeypatch):
    monkeypatch.setenv("SONAR_TOKEN", "squ_x")
    with pytest.raises(ValueError, match="--project"):
        _validate()


def test_no_command_means_fetch_only(monkeypatch):
    monkeypatch.setenv("SONAR_TOKEN", "squ_x")
    s = SQSASTScanner(False, None, project="https://sonar.example.com/dashboard?id=P1")
    assert s.skip_sonar_scan is True


def _fake_fetcher(monkeypatch, result, branches=None):
    """Install a stand-in accuknox_sq_sast whose fetch_branch returns or raises `result`."""
    captured = {}
    if branches is None:
        branches = [{"name": "main", "isMain": True}]

    class Fetcher:
        def __init__(self, **kw):
            captured.update(kw)

        async def list_branches(self, key):
            captured["key"] = key
            return branches

        async def fetch_branch(self, key, branch):
            captured["branch"] = branch
            if isinstance(result, Exception):
                raise result
            return result

    pkg = types.ModuleType("accuknox_sq_sast")
    mod = types.ModuleType("accuknox_sq_sast.sonarqube_fetcher")
    mod.SonarQubeFetcher = Fetcher
    monkeypatch.setitem(sys.modules, "accuknox_sq_sast", pkg)
    monkeypatch.setitem(sys.modules, "accuknox_sq_sast.sonarqube_fetcher", mod)
    return captured


def test_incomplete_fetch_returns_no_file_so_nothing_is_uploaded(monkeypatch):
    # scan_command uploads whenever a result file comes back, so an incomplete
    # fetch must return no file. Exit code 1 lets --softfail decide pass or fail.
    monkeypatch.setenv("SONAR_TOKEN", "squ_x")
    _fake_fetcher(monkeypatch, RuntimeError("hotspots incomplete (page 2 of 3 failed)"))
    s = SQSASTScanner(True, "", project="https://sonar.example.com/dashboard?id=P1")
    assert s.run() == (1, None)


def test_fetches_main_branch_of_exact_project(monkeypatch):
    monkeypatch.setenv("SONAR_TOKEN", "squ_x")
    captured = _fake_fetcher(monkeypatch, "SQ-x.json")
    s = SQSASTScanner(True, "", project="https://sonar.example.com/dashboard?id=com.example.app.common%3Aapp-commons")
    assert s._run_ak_scan() == "SQ-x.json"
    assert captured["key"] == "com.example.app.common:app-commons"
    assert captured["sq_url"] == "https://sonar.example.com"


def test_ssh_repo_url_is_sent_as_https(monkeypatch):
    # The AccuKnox SonarQube parser fails the whole import on an SSH URL.
    monkeypatch.setenv("SONAR_TOKEN", "squ_x")
    s = SQSASTScanner(True, "", repo_url="git@github.com:acme/app.git",
                      project="https://sonar.example.com/dashboard?id=P1")
    assert s.repo_url == "https://github.com/acme/app.git"


@pytest.mark.parametrize("repo_url, warns", [
    ("https://github.com/acme/app", False),
    ("https://gitlab.corp.local/team/app", False),
    ("https://bitbucket.org/acme/app", False),
    ("https://git.corp.local/team/app", True),
])
def test_warns_when_accuknox_cannot_link_the_git_host(monkeypatch, repo_url, warns):
    monkeypatch.setenv("SONAR_TOKEN", "squ_x")
    messages = []
    monkeypatch.setattr(SQSASTScanner, "_run_ak_scan", lambda self: None)
    import aspm_cli.scan.sq_sast as sq_module
    monkeypatch.setattr(sq_module.Logger, "get_logger",
                        staticmethod(lambda: types.SimpleNamespace(
                            warning=messages.append, info=lambda *a: None,
                            error=lambda *a: None, debug=lambda *a: None)))
    SQSASTScanner(True, "", repo_url=repo_url, project="https://sonar.example.com/dashboard?id=P1").run()
    assert any("doesn't support git host" in m for m in messages) == warns


def test_fetches_the_branch_sonarqube_marks_main_not_the_first_listed(monkeypatch):
    monkeypatch.setenv("SONAR_TOKEN", "squ_x")
    branches = [{"name": "develop", "isMain": False}, {"name": "master", "isMain": True}]
    captured = _fake_fetcher(monkeypatch, "SQ-x.json", branches=branches)
    s = SQSASTScanner(True, "", project="https://sonar.example.com/dashboard?id=P1")
    assert s._run_ak_scan() == "SQ-x.json"
    assert captured["branch"] == "master"


def test_no_main_branch_uploads_nothing(monkeypatch):
    monkeypatch.setenv("SONAR_TOKEN", "squ_x")
    _fake_fetcher(monkeypatch, "SQ-x.json", branches=[{"name": "develop", "isMain": False}])
    s = SQSASTScanner(True, "", project="https://sonar.example.com/dashboard?id=P1")
    assert s.run() == (1, None)
