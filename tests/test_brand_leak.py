"""A partner build must never show "AccuKnox" to its users.

By default this runs the CLI from source with the made-up partner in tests/fixtures. A partner's
own build runs it against its installed wheel or binary: set BRAND_LEAK_CMD to the command and
BRAND_LEAK_PROFILE to the partner's profile file. Every case runs with an empty HOME, so no installed tool,
cache or config of this machine changes the output.
"""
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
PROFILE = Path(os.environ.get("BRAND_LEAK_PROFILE") or ROOT / "tests" / "fixtures" / "partner_example.json")
BRAND = json.loads(PROFILE.read_text())

# Text that may still say AccuKnox in a partner build. Each entry is a place, not a name a user
# reads: a host or image the build still downloads from until the partner gives its own.
ALLOWLIST = (
    # Interim host for the scanner bundles (a profile's tool_download_base, until the partner hosts its own).
    "github.com/accuknox/aspm-scanner-cli/releases/download",
    # Interim registry for the scanner images; the images are a January item for the partner registry.
    "public.ecr.aws/k9v9d5v2/accuknox/",
)

FAKE_TOKEN = "e30.e30.e30"  # three base64 "{}" parts: a JWT shape with no issuer


def _command():
    installed = os.environ.get("BRAND_LEAK_CMD")
    if installed:
        path = shutil.which(installed)
        assert path, f"{installed} is not on PATH"
        return [path]
    # From source: load the profile first, then start the CLI.
    code = (
        "import json, sys\n"
        "from aspm_cli import brand\n"
        f"brand.set_brand(brand.brand_from_dict(json.load(open({str(PROFILE)!r}))))\n"
        "sys.argv = ['" + BRAND["command_name"] + "'] + sys.argv[1:]\n"
        "from aspm_cli.cli import main\n"
        "main()\n"
    )
    return [sys.executable, "-c", code]


CASES = {
    "help": ["--help"],
    "version": ["--version"],
    "no-command": [],
    "unknown-command": ["gate"],
    "scan-help": ["scan", "--help"],
    "scan-iac-help": ["scan", "iac", "--help"],
    "scan-container-help": ["scan", "container", "--help"],
    "hidden-scan-type": ["scan", "sast", "--command", "."],
    "tool-help": ["tool", "--help"],
    "tool-install-help": ["tool", "install", "--help"],
    "tool-update-help": ["tool", "update", "--help"],
    "tool-bad-type": ["tool", "install", "--type", "sast"],
    # No endpoint, and a token with no issuer: the "endpoint required" error.
    "upload-no-endpoint": ["scan", "--token", FAKE_TOKEN, "iac", "--command", "-d ."],
    # Partner variables only: the label default, then the upload to an endpoint nobody listens on.
    "upload-env-only": ["scan", "iac", "--command", "-d ."],
    # Scanner not installed: the "run tool install" hint.
    "iac-skip-upload": ["scan", "--skip-upload", "iac", "--command", "-d ."],
    "container-skip-upload": ["scan", "--skip-upload", "container", "--command", "image alpine:3.19"],
    "container-sbom-no-project": ["scan", "container", "--command", "image alpine:3.19", "--generate-sbom"],
}


def _leaks(text):
    for allowed in ALLOWLIST:
        text = text.replace(allowed, "")
    return sorted({line.strip() for line in text.splitlines() if re.search("accuknox", line, re.IGNORECASE)})


@pytest.mark.parametrize("name", sorted(CASES))
def test_partner_output_never_says_accuknox(name, tmp_path):
    prefix = BRAND["env_prefix"]
    env = {k: v for k, v in os.environ.items() if not k.startswith(("ACCUKNOX_", prefix))}
    env.update({
        "HOME": str(tmp_path),
        "USERPROFILE": str(tmp_path),
        "COLUMNS": "120",
        "SOFT_FAIL": "FALSE",
    })
    # From source the checkout must be importable. An installed command must use only its own
    # package: the checkout on PYTHONPATH would load without the build's _brand.json.
    if os.environ.get("BRAND_LEAK_CMD"):
        env.pop("PYTHONPATH", None)
    else:
        env["PYTHONPATH"] = str(ROOT)
    if name == "upload-env-only":
        env.update({f"{prefix}TOKEN": FAKE_TOKEN, f"{prefix}ENDPOINT": "http://127.0.0.1:9"})
    work = tmp_path / "project"
    work.mkdir()
    result = subprocess.run(_command() + CASES[name], capture_output=True, text=True, env=env, cwd=work, timeout=180)
    output = result.stdout + result.stderr
    assert output.strip(), "the command printed nothing"
    assert not _leaks(output), f"{BRAND['display_name']} build shows AccuKnox:\n" + "\n".join(_leaks(output))
