"""Perl (CPAN) discovery: vendored distributions and declared prerequisites.

No advisory source covers CPAN here, so these are listed (name, version) and never looked up.
"""
from __future__ import annotations

import json
import os
import re
from typing import Dict, List, Optional, Set, Tuple

from aspm_cli.inference.base import (
    CONFIDENCE_A,
    CONFIDENCE_B,
    CONFIDENCE_C,
    SOURCE_DECLARED,
    SOURCE_VENDORED,
    InferenceResult,
    InferredDep,
    LanguageInferrer,
    identity_key,
    is_reported,
    normalize_existing,
)
from aspm_cli.inference.vendored import PRUNE_DIRS, VENDOR_DIRS, is_native_library, iter_vendored_dirs

MAX_BYTES = 512_000
_REQUIRES_RE = re.compile(
    r"""^[ \t]*(?:requires|recommends|test_requires|build_requires|configure_requires)\b[ \t(]*['"]([A-Za-z_][\w:]*)['"]"""
    r"""(?:[ \t]*(?:,|=>)[ \t]*['"]?([^'";#)\n]+?)['"]?)?[ \t)]*;""",
    re.MULTILINE,
)
_PREREQ_RE = re.compile(r"\b(?:PREREQ_PM|BUILD_REQUIRES|TEST_REQUIRES)\b\s*=>\s*\{([^}]*)\}", re.DOTALL)
_PAIR_RE = re.compile(r"""['"]?([A-Za-z_][\w:]*)['"]?\s*=>\s*['"]?([\w.]+)['"]?""")
_PM_VERSION_RE = re.compile(r"""^\s*(?:our\s+)?\$(?:[\w:]+::)?VERSION\s*=\s*(?:version->\w+\(\s*)?['"]?(v?\d[\d._]*)""", re.MULTILINE)
_PACKAGE_VERSION_RE = re.compile(r"^\s*package\s+[\w:]+\s+(v?\d[\d._]*)", re.MULTILINE)


def _read(path: str) -> Optional[str]:
    try:
        if os.path.getsize(path) > MAX_BYTES:
            return None
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            return handle.read()
    except OSError:
        return None


def _dist_name(name: str) -> str:
    return name.strip().replace("::", "-")


def _module_version(directory: str, name: str) -> Optional[str]:
    """$VERSION of the distribution's main module: lib/Apache/Reload.pm for Apache-Reload."""
    parts = name.split("-")
    candidates = [os.path.join(directory, "lib", *parts) + ".pm", os.path.join(directory, *parts) + ".pm",
                  os.path.join(directory, parts[-1] + ".pm")]
    for path in candidates:
        text = _read(path) if os.path.isfile(path) else None
        match = (_PM_VERSION_RE.search(text) or _PACKAGE_VERSION_RE.search(text)) if text else None
        if match:
            return match.group(1)
    return None


def _has_perl_files(directory: str) -> bool:
    if any(os.path.isfile(os.path.join(directory, f)) for f in ("Makefile.PL", "Build.PL")):
        return True
    for base in (directory, os.path.join(directory, "lib")):
        for _dirpath, _dirnames, filenames in os.walk(base):
            if any(f.endswith(".pm") for f in filenames):
                return True
            if base == directory:
                break  # the package root only, then lib/ in depth
    return False


def claims(directory: str, folder: str) -> bool:
    """True when this inferrer reports the directory, so the C/C++ one must not."""
    return _distribution(directory, folder) is not None


def _distribution(directory: str, folder: str, in_container: bool = False) -> Optional[Tuple[str, Optional[str], str]]:
    """(distribution name, version, evidence file) of a vendored CPAN distribution, or None."""
    if not in_container and (is_native_library(directory) or not _has_perl_files(directory)):
        return None  # a C library with Perl bindings, or a META.json that is not CPAN's
    name = version = evidence = None
    text = _read(os.path.join(directory, "META.json"))
    if text:
        try:
            meta = json.loads(text)
            name, version, evidence = meta.get("name"), meta.get("version"), "META.json"
        except (ValueError, AttributeError):
            pass
    text = None if name else _read(os.path.join(directory, "META.yml"))
    if text:
        found = re.search(r"^name:\s*['\"]?([\w:.-]+)", text, re.MULTILINE)
        if found:
            name, evidence = found.group(1), "META.yml"
            ver = re.search(r"^version:\s*['\"]?(v?\d[\w.]*)", text, re.MULTILINE)
            version = ver.group(1) if ver else None
    text = _read(os.path.join(directory, "Makefile.PL"))
    if text:
        found = re.search(r"""\b(?:DISTNAME|NAME)\b['"]?\s*=>\s*['"]([\w:-]+)['"]""", text)
        if found and not name:
            name, evidence = found.group(1), "Makefile.PL"
        ver = re.search(r"""\bVERSION\b['"]?\s*=>\s*['"]?(v?\d[\d._]*)""", text)
        if ver and not version:
            version = ver.group(1)
    if not name:
        if not in_container:
            return None
        name, evidence = folder, folder + "/"
    name = _dist_name(str(name))
    version = str(version).strip() if version not in (None, "", "undef") else _module_version(directory, name)
    if not evidence or (evidence == folder + "/" and not version and not in_container):
        return None
    return name, version, evidence


class PerlInferrer(LanguageInferrer):
    language = "perl"

    def detect(self, root: str) -> bool:
        for _dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [d for d in dirnames if d not in PRUNE_DIRS]
            if any(f in ("cpanfile", "Makefile.PL", "META.json") or f.endswith(".pm") for f in filenames):
                return True
        return any(v.language == "perl" for v in iter_vendored_dirs(os.path.abspath(root)))

    def infer(self, root: str, existing_names: Optional[Set[str]] = None) -> InferenceResult:
        root = os.path.abspath(root)
        existing = normalize_existing(existing_names)
        found: Dict[str, InferredDep] = {}
        for vendored in iter_vendored_dirs(root):
            if vendored.language == "python":
                continue
            dist = _distribution(vendored.path, vendored.name, vendored.language == "perl")
            if not dist:
                continue
            name, version, evidence = dist
            rel = os.path.relpath(vendored.path, root).replace(os.sep, "/")
            where = f"{rel}/" if evidence.endswith("/") else f"{rel}/{evidence}"
            found[identity_key(name, "cpan")] = self._dep(name, version, CONFIDENCE_B if version else CONFIDENCE_C,
                                                          SOURCE_VENDORED, where, "vendored")
        for name, constraint, where in self._declared(root):
            exact = re.match(r"^==\s*(v?\d[\d._]*)$", constraint or "")
            key = identity_key(name, "cpan")
            if key in found:
                found[key].evidence.append(where)
                continue
            dep = self._dep(_dist_name(name), exact.group(1) if exact else None,
                            CONFIDENCE_A if exact else CONFIDENCE_C, SOURCE_DECLARED, where, "build-file")
            if constraint and not exact:
                dep.constraint = constraint if constraint[0] in "<>=!" else f">={constraint}"
            found[key] = dep
        result = InferenceResult()
        result.deps = sorted((d for k, d in found.items() if not is_reported(k, d.version, existing)),
                             key=lambda d: d.name.lower())
        return result

    @staticmethod
    def _dep(name, version, confidence, source, where, kind) -> InferredDep:
        purl = f"pkg:cpan/{name}" + (f"@{version}" if version else "")
        return InferredDep(name, version, purl, "cpan", confidence, source, [where], kind=kind)

    @staticmethod
    def _declared(root: str) -> List[Tuple[str, Optional[str], str]]:
        """Prerequisites of the scanned project itself: cpanfile anywhere outside vendor dirs, root Makefile.PL."""
        out: List[Tuple[str, Optional[str], str]] = []
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = sorted(d for d in dirnames if d not in PRUNE_DIRS and d.lower() not in VENDOR_DIRS)
            for fname in filenames:
                if fname != "cpanfile" and not (fname == "Makefile.PL" and dirpath == root):
                    continue
                text = _read(os.path.join(dirpath, fname))
                if not text:
                    continue
                rel = os.path.relpath(os.path.join(dirpath, fname), root).replace(os.sep, "/")
                if fname == "cpanfile":
                    pairs = [(m.group(1), m.group(2), m.start()) for m in _REQUIRES_RE.finditer(text)]
                else:
                    pairs = [(p.group(1), p.group(2), m.start())
                             for m in _PREREQ_RE.finditer(text) for p in _PAIR_RE.finditer(m.group(1))]
                for name, constraint, pos in pairs:
                    if name == "perl":
                        continue
                    constraint = (constraint or "").strip()
                    out.append((name, None if constraint in ("", "0") else constraint,
                                f"{rel}:{text.count(chr(10), 0, pos) + 1}"))
        return out
