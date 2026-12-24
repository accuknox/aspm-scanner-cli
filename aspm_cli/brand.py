"""Brand profile: the names, prefixes and hosts that differ between builds of this CLI.

One codebase ships more than one brand: AccuKnox, and partner builds. The brand is fixed at
build time: ``packaging/brand_build.py`` copies a profile (``brands/<id>.json``, or a partner's
own file) into the package as ``aspm_cli/_brand.json``. A source checkout or an older build without that file is the AccuKnox
brand, with exactly the values this CLI always had. The brand is never picked from the executable
name, because ``python -m``, renamed files, symlinks, Windows ``.exe`` names and Docker entry points
all break that.

For the AccuKnox brand every helper here is a no-op, so AccuKnox users see no change.
"""
from __future__ import annotations

import json
import os
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Mapping, MutableMapping, Optional, Tuple

ACCUKNOX_ENV_PREFIX = "ACCUKNOX_"
BRAND_FILE_NAME = "_brand.json"

# Every key a profile must carry. brands/*.json and the AccuKnox defaults below both follow it.
PROFILE_KEYS = (
    "id",
    "package_name",
    "command_name",
    "display_name",
    "description",
    "author",
    "author_email",
    "env_prefix",
    "default_endpoint",
    "tool_download_base",
    "sbom_vendor",
    "sbom_tool_name",
    "sbom_default_author",
    "install_dirs",
    "commands",
    "scan_types",
    "tool_types",
)


@dataclass(frozen=True)
class Brand:
    id: str
    package_name: str
    command_name: str
    display_name: str
    description: str
    author: str
    author_email: str
    env_prefix: str
    default_endpoint: Optional[str]
    tool_download_base: str
    sbom_vendor: str
    sbom_tool_name: str
    sbom_default_author: str
    install_dirs: Mapping[str, str] = field(default_factory=dict)
    # None means "every command / scan type / tool type", which is the AccuKnox brand.
    commands: Optional[Tuple[str, ...]] = None
    scan_types: Optional[Tuple[str, ...]] = None
    tool_types: Optional[Tuple[str, ...]] = None

    @property
    def is_accuknox(self) -> bool:
        return self.id == "accuknox"

    def allows_command(self, name: str) -> bool:
        return self.commands is None or name in self.commands

    def allows_scan_type(self, name: str) -> bool:
        return self.scan_types is None or name.lower() in self.scan_types

    def allows_tool_type(self, name: str) -> bool:
        return self.tool_types is None or name in self.tool_types


# The AccuKnox brand: the exact values this CLI used before brand profiles existed.
# brands/accuknox.json must match this; tests/test_brand.py checks that it does.
ACCUKNOX = Brand(
    id="accuknox",
    package_name="accuknox-aspm-scanner",
    command_name="accuknox-aspm-scanner",
    display_name="AccuKnox",
    description="AccuKnox ASPM Scanner",
    author="AccuKnox",
    author_email="accuknox@accuknox.com",
    env_prefix=ACCUKNOX_ENV_PREFIX,
    default_endpoint=None,
    tool_download_base="https://github.com/accuknox/aspm-scanner-cli/releases/download",
    sbom_vendor="AccuKnox",
    sbom_tool_name="accuknox-container-scanner",
    sbom_default_author="AccuKnox ASPM Scanner",
    install_dirs={"windows": "AccuKnox", "user": "accuknox", "global": "accuknox-aspm-scanner"},
)


def _tuple_or_none(value):
    return None if value is None else tuple(value)


def brand_from_dict(data: Mapping) -> Brand:
    missing = [k for k in PROFILE_KEYS if k not in data]
    if missing:
        raise ValueError(f"brand profile is missing keys: {', '.join(missing)}")
    extra = sorted(set(data) - set(PROFILE_KEYS))
    if extra:
        raise ValueError(f"brand profile has unknown keys: {', '.join(extra)}")
    if not re.fullmatch(r"[A-Z][A-Z0-9]*_", data["env_prefix"]):
        raise ValueError("env_prefix must be upper case and end with '_', such as 'PARTNER_'")
    install_dirs = dict(data["install_dirs"])
    if set(install_dirs) != {"windows", "user", "global"}:
        raise ValueError("install_dirs needs exactly the keys windows, user and global")
    return Brand(
        id=data["id"],
        package_name=data["package_name"],
        command_name=data["command_name"],
        display_name=data["display_name"],
        description=data["description"],
        author=data["author"],
        author_email=data["author_email"],
        env_prefix=data["env_prefix"],
        default_endpoint=data["default_endpoint"] or None,
        tool_download_base=data["tool_download_base"].rstrip("/"),
        sbom_vendor=data["sbom_vendor"],
        sbom_tool_name=data["sbom_tool_name"],
        sbom_default_author=data["sbom_default_author"],
        install_dirs=install_dirs,
        commands=_tuple_or_none(data["commands"]),
        scan_types=_tuple_or_none(data["scan_types"]),
        tool_types=_tuple_or_none(data["tool_types"]),
    )


def _brand_file_candidates():
    yield Path(__file__).with_name(BRAND_FILE_NAME)
    bundle_dir = getattr(sys, "_MEIPASS", None)  # PyInstaller one-file bundle
    if bundle_dir:
        yield Path(bundle_dir) / "aspm_cli" / BRAND_FILE_NAME


def load_brand() -> Brand:
    for candidate in _brand_file_candidates():
        if candidate.is_file():
            return brand_from_dict(json.loads(candidate.read_text(encoding="utf-8")))
    return ACCUKNOX


_current: Optional[Brand] = None


def get_brand() -> Brand:
    global _current
    if _current is None:
        _current = load_brand()
    return _current


def set_brand(brand: Optional[Brand]) -> None:
    """Override the brand for the rest of the process (tests). ``None`` reloads it from the package."""
    global _current
    _current = brand


def apply_env_aliases(env: Optional[MutableMapping[str, str]] = None, brand: Optional[Brand] = None) -> None:
    """Make ``<PREFIX>NAME`` work wherever the code reads ``ACCUKNOX_NAME``.

    A partner brand documents its own variables (``PARTNER_TOKEN``). Each one that is set is
    copied onto its ``ACCUKNOX_`` twin before anything reads the environment, so every reader,
    including the scanner subprocesses, sees it. The brand's variable wins over an
    ``ACCUKNOX_`` one. The AccuKnox brand changes nothing.
    """
    env = os.environ if env is None else env
    brand = brand or get_brand()
    prefix = brand.env_prefix
    if prefix == ACCUKNOX_ENV_PREFIX:
        return
    for key, value in list(env.items()):
        if key.startswith(prefix) and len(key) > len(prefix):
            env[ACCUKNOX_ENV_PREFIX + key[len(prefix):]] = value


# Hosts, image references and paths are left alone by rewrite(): changing them would point a reader
# at a place that does not exist. Interim hosts that still name AccuKnox are listed in the leak
# test's allowlist until the partner gives its own.
_LOCATION = re.compile(
    r"(?:https?://|[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+/)\S*"  # a URL, or a host or registry path such as public.ecr.aws/x/y
    r"|(?<![\w.-])(?:~|[A-Za-z]:)?[/\\][^\s'\"`]+"  # a file system path
)
_ACCUKNOX_WORD = re.compile(r"accuknox", re.IGNORECASE)


def _rewrite_plain(text: str, brand: Brand) -> str:
    text = text.replace(ACCUKNOX.command_name, brand.command_name)
    text = text.replace(ACCUKNOX.sbom_tool_name, brand.sbom_tool_name)
    text = text.replace(ACCUKNOX_ENV_PREFIX, brand.env_prefix)
    return _ACCUKNOX_WORD.sub(brand.display_name, text)


def rewrite(text, brand: Optional[Brand] = None):
    """Text a user reads, with the AccuKnox names swapped for the brand's.

    Used on help text, log lines and error messages. The AccuKnox brand returns the text unchanged.
    """
    brand = brand or get_brand()
    if brand.is_accuknox or not isinstance(text, str) or not text:
        return text
    out, last = [], 0
    for match in _LOCATION.finditer(text):
        out.append(_rewrite_plain(text[last:match.start()], brand))
        out.append(match.group(0))
        last = match.end()
    out.append(_rewrite_plain(text[last:], brand))
    return "".join(out)


def install_dir_name(kind: str) -> str:
    """Folder name for installed scanner tools: kind is ``windows``, ``user`` or ``global``."""
    return get_brand().install_dirs[kind]
