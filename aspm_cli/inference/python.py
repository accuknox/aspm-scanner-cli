"""Vendored Python packages that no requirements file lists (PKG-INFO, METADATA, setup.py, __version__)."""
from __future__ import annotations

import os
import re
from typing import Dict, Optional, Set, Tuple

from aspm_cli.inference.base import (
    CONFIDENCE_B,
    CONFIDENCE_C,
    SOURCE_VENDORED,
    InferenceResult,
    InferredDep,
    LanguageInferrer,
    identity_key,
    is_reported,
    normalize_existing,
)
from aspm_cli.inference.vendored import is_native_library, iter_vendored_dirs

MAX_BYTES = 512_000


def _read(path: str) -> Optional[str]:
    try:
        if os.path.getsize(path) > MAX_BYTES:
            return None
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            return handle.read()
    except OSError:
        return None


def _header(text: str, field: str) -> Optional[str]:
    match = re.search(rf"^{field}:[ \t]*(\S+)[ \t]*$", text.split("\n\n", 1)[0], re.MULTILINE)
    return match.group(1) if match else None


def _keyword(text: str, field: str) -> Optional[str]:
    match = re.search(rf"""\b{field}\s*=\s*['"]([^'"\n]+)['"]""", text)
    return match.group(1).strip() if match else None


def _package(directory: str, folder: str, in_python_container: bool) -> Optional[Tuple[str, Optional[str], str]]:
    """(name, version, evidence file). Only static reads: setup.py is never executed."""
    name = version = evidence = None
    for fname in ("PKG-INFO", "METADATA"):
        text = _read(os.path.join(directory, fname))
        if text and _header(text, "Name"):
            name, version, evidence = _header(text, "Name"), _header(text, "Version"), fname
            break
    setup = _read(os.path.join(directory, "setup.py"))
    if not name and not in_python_container and (
            is_native_library(directory)
            or any(os.path.isfile(os.path.join(directory, f)) for f in ("Makefile", "Makefile.am"))):
        return None  # setup.py of a C library's bindings: the library is the dependency
    if setup and (not name or not version):
        name = name or _keyword(setup, "name")
        version = version or _keyword(setup, "version")
        evidence = evidence or "setup.py"
    if not name and not setup and not in_python_container:
        return None
    name = name or folder
    if not version:
        for rel in ("__init__.py", os.path.join(name.replace("-", "_"), "__init__.py"), "__version__.py"):
            text = _read(os.path.join(directory, rel))
            match = re.search(r"""^__version__\s*=\s*['"]([^'"\n]+)['"]""", text, re.MULTILINE) if text else None
            if match:
                version, evidence = match.group(1), evidence or rel.replace(os.sep, "/")
                break
    if version and not re.match(r"^v?\d", version):
        version = None
    if not evidence and not in_python_container:
        return None
    return name, version, evidence


def claims(directory: str, folder: str) -> bool:
    """True when this inferrer reports the directory, so the C/C++ one must not."""
    return _package(directory, folder, False) is not None


class PythonInferrer(LanguageInferrer):
    language = "python"

    def detect(self, root: str) -> bool:
        return next(iter_vendored_dirs(os.path.abspath(root)), None) is not None

    def infer(self, root: str, existing_names: Optional[Set[str]] = None) -> InferenceResult:
        root = os.path.abspath(root)
        existing = normalize_existing(existing_names)
        found: Dict[str, InferredDep] = {}
        for vendored in iter_vendored_dirs(root):
            if vendored.language == "perl":
                continue
            package = _package(vendored.path, vendored.name, vendored.language == "python")
            if not package:
                continue
            name, version, evidence = package
            key = identity_key(name, "pypi")
            if is_reported(key, version, existing):
                continue
            rel = os.path.relpath(vendored.path, root).replace(os.sep, "/")
            slug = re.sub(r"[-_.]+", "-", name).lower()
            purl = f"pkg:pypi/{slug}" + (f"@{version}" if version else "")
            found[f"{key}@{version}"] = InferredDep(name, version, purl, "pypi", CONFIDENCE_B if version else CONFIDENCE_C,
                                                    SOURCE_VENDORED, [f"{rel}/{evidence or ''}"], kind="vendored")
        result = InferenceResult()
        result.deps = sorted(found.values(), key=lambda d: d.name.lower())
        return result
