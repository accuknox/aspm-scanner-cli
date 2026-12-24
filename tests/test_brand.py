"""Brand profiles: AccuKnox stays exactly as it was, and a partner brand renames what users see."""
import argparse
import json
import os
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from aspm_cli import brand as brand_mod
from aspm_cli.brand import ACCUKNOX, apply_env_aliases, brand_from_dict, rewrite
from aspm_cli.utils.scan_runner import build_accuknox_config, default_label

ROOT = Path(__file__).resolve().parent.parent
PARTNER_FILE = ROOT / "tests" / "fixtures" / "partner_example.json"
PARTNER = brand_from_dict(json.loads(PARTNER_FILE.read_text()))


def test_accuknox_profile_matches_the_built_in_defaults():
    assert brand_from_dict(json.loads((ROOT / "brands" / "accuknox.json").read_text())) == ACCUKNOX


def test_a_checkout_without_a_brand_file_is_accuknox():
    assert not (ROOT / "aspm_cli" / "_brand.json").exists(), "remove aspm_cli/_brand.json before running the tests"
    assert brand_mod.load_brand() == ACCUKNOX


def test_accuknox_keeps_its_names():
    assert ACCUKNOX.command_name == "accuknox-aspm-scanner"
    assert ACCUKNOX.env_prefix == "ACCUKNOX_"
    assert ACCUKNOX.commands is None and ACCUKNOX.scan_types is None and ACCUKNOX.tool_types is None


def test_profile_must_have_every_key_and_nothing_else():
    data = json.loads(PARTNER_FILE.read_text())
    with pytest.raises(ValueError, match="missing"):
        brand_from_dict({k: v for k, v in data.items() if k != "env_prefix"})
    with pytest.raises(ValueError, match="unknown"):
        brand_from_dict({**data, "colour": "red"})
    with pytest.raises(ValueError, match="env_prefix"):
        brand_from_dict({**data, "env_prefix": "example"})


@pytest.mark.parametrize("text", [
    "Accuknox Endpoint is required. Set ACCUKNOX_ENDPOINT.",
    "Run `accuknox-aspm-scanner tool install --type syft`.",
    "Downloading https://github.com/accuknox/aspm-scanner-cli/releases/download/v0.10.1/iac.tar.gz",
    "",
    None,
])
def test_rewrite_changes_nothing_for_accuknox(text):
    assert rewrite(text, ACCUKNOX) == text


def test_rewrite_renames_for_a_partner_brand():
    assert rewrite("Accuknox Endpoint is required. Set ACCUKNOX_ENDPOINT or ACCUKNOX_TOKEN.", PARTNER) == (
        "ExampleCo Endpoint is required. Set EXAMPLE_ENDPOINT or EXAMPLE_TOKEN."
    )
    assert rewrite("Run `accuknox-aspm-scanner tool install --type syft`.", PARTNER) == (
        "Run `example-scanner tool install --type syft`."
    )
    assert rewrite("The label created in AccuKnox; ACCUKNOX ASPM", PARTNER) == "The label created in ExampleCo; ExampleCo ASPM"
    assert rewrite("tool: accuknox-container-scanner", PARTNER) == "tool: exampleco-container-scanner"


def test_rewrite_leaves_urls_images_and_paths_alone():
    for location in (
        "https://github.com/accuknox/aspm-scanner-cli/releases/download/v0.10.1/iac.tar.gz",
        "public.ecr.aws/k9v9d5v2/accuknox/trivy:0.69.3",
        "/usr/share/accuknox-aspm-scanner/tools",
        "C:\\Users\\me\\AppData\\Local\\Programs\\AccuKnox",
    ):
        assert rewrite(f"AccuKnox: fetching {location} now", PARTNER) == f"ExampleCo: fetching {location} now"


def test_env_aliases_copy_partner_variables_and_win():
    env = {"EXAMPLE_TOKEN": "vc", "ACCUKNOX_TOKEN": "ak", "EXAMPLE_LABEL": "app", "ACCUKNOX_TENANT": "7", "EXAMPLE_": "x"}
    apply_env_aliases(env, PARTNER)
    assert env["ACCUKNOX_TOKEN"] == "vc"
    assert env["ACCUKNOX_LABEL"] == "app"
    assert env["ACCUKNOX_TENANT"] == "7"
    assert "ACCUKNOX_" not in env


def test_env_aliases_do_nothing_for_accuknox():
    env = {"EXAMPLE_TOKEN": "vc", "ACCUKNOX_TOKEN": "ak"}
    apply_env_aliases(env, ACCUKNOX)
    assert env == {"EXAMPLE_TOKEN": "vc", "ACCUKNOX_TOKEN": "ak"}


def _args(**kw):
    base = dict(endpoint=None, label=None, token=None, tenant=None, project_name=None, skip_upload=False, scantype="IAC", command="-d .")
    base.update(kw)
    return SimpleNamespace(**base)


@pytest.mark.parametrize("env,expected", [
    ({"GITHUB_REPOSITORY": "acme/payments-api"}, "acme-payments-api"),
    ({"CI_PROJECT_PATH": "group/sub/app"}, "group-sub-app"),
    ({"BITBUCKET_REPO_FULL_NAME": "team/repo"}, "team-repo"),
    ({"BUILD_REPOSITORY_NAME": "Repo Name"}, "Repo-Name"),
])
def test_default_label_uses_the_ci_repository(env, expected):
    assert default_label(_args(), env) == expected


@pytest.mark.parametrize("command,expected", [
    ("image alpine:3.19", "alpine"),
    ("image --severity HIGH registry.example.com/team/api:1.2@sha256:abc", "api"),
    ("fs .", None),
])
def test_default_label_for_a_container_scan_uses_the_image(command, expected, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    label = default_label(_args(scantype="CONTAINER", command=command), {})
    assert label == (expected or tmp_path.name)


def test_default_label_falls_back_to_the_folder(tmp_path, monkeypatch):
    folder = tmp_path / "my service"
    folder.mkdir()
    monkeypatch.chdir(folder)
    assert default_label(_args(), {}) == "my-service"


def test_an_explicit_label_always_wins(monkeypatch):
    monkeypatch.setenv("GITHUB_REPOSITORY", "acme/payments-api")
    monkeypatch.delenv("ACCUKNOX_LABEL", raising=False)
    assert build_accuknox_config(_args(label="POC"))["accuknox_label"] == "POC"
    monkeypatch.setenv("ACCUKNOX_LABEL", "from-env")
    assert build_accuknox_config(_args())["accuknox_label"] == "from-env"
    monkeypatch.delenv("ACCUKNOX_LABEL")
    assert build_accuknox_config(_args())["accuknox_label"] == "acme-payments-api"


def test_skip_upload_needs_no_label(monkeypatch):
    monkeypatch.delenv("ACCUKNOX_LABEL", raising=False)
    assert build_accuknox_config(_args(skip_upload=True))["accuknox_label"] is None


def _run_cli(brand_file, *argv, env=None, cwd=None):
    """Run the CLI in a fresh interpreter with the given brand profile (None: the package's own)."""
    code = (
        "import json, sys\n"
        "from aspm_cli import brand\n"
        f"profile = {str(brand_file) if brand_file else ''!r}\n"
        "if profile: brand.set_brand(brand.brand_from_dict(json.load(open(profile))))\n"
        f"sys.argv = ['cli'] + {list(argv)!r}\n"
        "from aspm_cli.cli import main\n"
        "main()\n"
    )
    full_env = {k: v for k, v in os.environ.items() if not k.startswith(("ACCUKNOX_", "EXAMPLE_"))}
    full_env.update({"COLUMNS": "120", "PYTHONPATH": str(ROOT)})
    full_env.update(env or {})
    return subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, env=full_env, cwd=cwd or ROOT, timeout=120)


def test_accuknox_cli_lists_every_command_and_scan_type():
    top = _run_cli(None, "--help")
    assert top.returncode == 0
    assert "usage: accuknox-aspm-scanner" in top.stdout
    for command in ("cert-in-check", "gate", "pipeline", "pre-commit", "scan", "tool"):
        assert command in top.stdout
    scan = _run_cli(None, "scan", "--help").stdout
    for scan_type in ("iac", "sq-sast", "secret", "container", "sast", "dast", "sca", "ml-scan", "api-discovery", "sbom", "mobile"):
        assert scan_type in scan
    assert "--quality-gate" in scan
    version = _run_cli(None, "--version")
    assert version.stdout.strip().endswith("accuknox-aspm-scanner v" + __import__("aspm_cli.utils.version", fromlist=["x"]).get_version())


def test_partner_cli_ships_only_its_scope():
    vc = PARTNER_FILE
    top = _run_cli(vc, "--help").stdout
    assert "{scan,tool}" in top
    scan = _run_cli(vc, "scan", "--help").stdout
    assert "{iac,container}" in scan
    assert "--quality-gate" not in scan
    assert "{iac,container,syft}" in _run_cli(vc, "tool", "install", "--help").stdout
    hidden = _run_cli(vc, "scan", "sast", "--command", "x")
    assert hidden.returncode == 2 and "invalid choice: 'sast'" in hidden.stderr
    assert _run_cli(vc, "gate", "--help").returncode == 2


def test_cert_in_claim_names_the_brand():
    from aspm_cli.certin.validate import attestation_properties

    report = {"profile": "p", "status": "s", "populated_pct": 1, "declared_unknown_pct": 0, "components": 1, "validator_version": "1"}
    assert attestation_properties(report)["claim"].startswith("Self-assessed by AccuKnox against")
    brand_mod.set_brand(PARTNER)
    try:
        assert attestation_properties(report)["claim"].startswith("Self-assessed by ExampleCo against")
    finally:
        brand_mod.set_brand(None)
