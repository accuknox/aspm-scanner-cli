"""Shared types for source-based dependency inference.

Inference is for repositories whose dependency tracker (``conan.lock``, ``requirements.txt`` ...)
is missing. It only ever *reads* the scanned tree; it never writes into it.
"""
from __future__ import annotations

import abc
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional
from urllib.parse import urlsplit, urlunsplit

CONFIDENCE_A = "A"  # explicit manifest-like evidence with a resolved version
CONFIDENCE_B = "B"  # version sniffed from a vendored tree
CONFIDENCE_C = "C"  # name only (an #include, or a version constraint with no resolved version)

# Sources a dependency can come from. ``registry`` ones can be matched against advisories;
# ``git`` / ``vendored`` / ``include-only`` ones are listed but never looked up.
SOURCE_REGISTRY = "registry"
SOURCE_GIT = "git"
SOURCE_VENDORED = "vendored"
SOURCE_INCLUDE = "include-only"
SOURCE_DECLARED = "declared"  # named by the project's own manifest, version not resolved
SOURCE_BUILD = "build-output"  # version read from a build directory or a sandboxed CMake configure

PROP_PREFIX = "accuknox:"
# cpan: no advisory source covers it here, so it is listed and not looked up
LOOKUP_BLOCKED_PURL_TYPES = frozenset({"generic", "github", "gitlab", "bitbucket", "cpan"})


def strip_url_credentials(url: str) -> str:
    """Drop ``user:token@`` from a URL so a private remote's credentials never reach the BOM."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return ""
    if "@" in parts.netloc:
        netloc = parts.netloc.rsplit("@", 1)[1]
        return urlunsplit((parts.scheme, netloc, parts.path, parts.query, parts.fragment))
    return url


def normalize_dep_name(name: str) -> str:
    """Comparison key for names across Trivy/Syft/inference (case, Conan namespaces, lib prefix)."""
    text = (name or "").strip().lower()
    text = text.rsplit("/", 1)[-1]
    return re.sub(r"[^a-z0-9]+", "", text)


def identity_key(name: str, purl_type: Optional[str] = None) -> str:
    """De-duplication key. Module paths (golang, composer, scoped npm) keep their full name: the last segment
    alone would make ``example.com/me/go`` hide a vendored ``go``. pypi and cpan are kept apart from the rest."""
    kind = (purl_type or "").lower()
    if kind in ("golang", "composer", "npm") and "/" in (name or ""):
        return f"{kind}:" + re.sub(r"[^a-z0-9]+", "", name.lower())
    if kind in ("pypi", "cpan"):
        return f"{kind}:" + re.sub(r"[^a-z0-9]+", "", (name or "").lower())
    return normalize_dep_name(name)


def canonical_version(version: Optional[str]) -> str:
    """Comparison form: v1.3.0-1 (rockspec revision), 1.3 and 1.3.0 are the same release."""
    text = (version or "").strip().lower()
    text = re.sub(r"^v(?=\d)", "", text)
    text = re.sub(r"-\d{1,2}$", "", text)
    return re.sub(r"(?<=\d)(?:\.0)+$", "", text)


ANY_VERSION = "*"


def normalize_existing(existing) -> Dict[str, set]:
    """``{identity key: {canonical versions}}`` of what other engines reported. A plain set of names (no version
    information) suppresses every version of those names."""
    if not existing:
        return {}
    if isinstance(existing, dict):
        return existing
    return {normalize_dep_name(name): {ANY_VERSION} for name in existing}


def existing_index(components) -> Dict[str, set]:
    index: Dict[str, set] = {}
    for comp in components:
        if not isinstance(comp, dict) or not comp.get("name") or comp.get("type") == "file":
            continue
        purl = comp.get("purl") or ""
        kind = purl[4:].split("/", 1)[0] if purl.startswith("pkg:") else None
        name = comp["name"]
        if comp.get("group") and kind in ("composer", "npm"):
            name = f"{comp['group']}/{name}"
        index.setdefault(identity_key(name, kind), set()).add(canonical_version(comp.get("version")))
    return index


def is_reported(key: str, version: Optional[str], existing: Dict[str, set]) -> bool:
    """Already listed: the same name, and either we add no version or the same release is there. A second
    vendored copy at another version is a different component."""
    versions = existing.get(key)
    if versions is None:
        return False
    return not version or ANY_VERSION in versions or canonical_version(version) in versions


@dataclass
class InferredDep:
    name: str
    version: Optional[str]
    purl: str
    ecosystem: str
    confidence: str
    source: str
    evidence: List[str] = field(default_factory=list)
    repo_url: Optional[str] = None
    constraint: Optional[str] = None
    kind: str = "source-import"  # source-import | build-file | vendored | submodule | platform
    category: Optional[str] = None  # platform deps only: language-runtime | platform-sdk | build-tool | system-library
    description: Optional[str] = None

    @property
    def lookup_eligible(self) -> bool:
        """True when advisories can be matched: a resolved version on a registry-style purl."""
        if not self.version or self.source in (SOURCE_GIT, SOURCE_INCLUDE):
            return False
        purl_type = self.purl[4:].split("/", 1)[0] if self.purl.startswith("pkg:") else ""
        return purl_type not in LOOKUP_BLOCKED_PURL_TYPES

    def to_component(self) -> Dict[str, Any]:
        props = [
            {"name": PROP_PREFIX + "inferred", "value": self.kind},
            {"name": PROP_PREFIX + "confidence", "value": self.confidence},
            {"name": PROP_PREFIX + "source", "value": self.source},
        ]
        if self.evidence:
            props.append({"name": PROP_PREFIX + "evidence", "value": "; ".join(self.evidence[:3])})
        if self.constraint:
            props.append({"name": PROP_PREFIX + "version-constraint", "value": self.constraint})
        if self.category:
            props.append({"name": PROP_PREFIX + "category", "value": self.category})
        comp: Dict[str, Any] = {
            "type": "library",
            "bom-ref": self.purl or f"inferred:{self.ecosystem}:{self.name}",
            "name": self.name,
            "properties": props,
        }
        if self.description:
            comp["description"] = self.description
        if self.version:
            comp["version"] = self.version
        if self.purl:
            comp["purl"] = self.purl
        if self.repo_url:
            comp["externalReferences"] = [{"type": "vcs", "url": strip_url_credentials(self.repo_url)}]
        return comp


@dataclass
class InferenceResult:
    deps: List[InferredDep] = field(default_factory=list)
    unresolved_includes: Dict[str, int] = field(default_factory=dict)
    files_scanned: int = 0

    def eligible(self) -> List[InferredDep]:
        return [d for d in self.deps if d.lookup_eligible]


class LanguageInferrer(abc.ABC):
    """One implementation per language; register in ``aspm_cli.inference.INFERRERS``."""

    language: str = ""

    @abc.abstractmethod
    def detect(self, root: str) -> bool:
        """Cheap check: does the tree contain sources of this language?"""

    @abc.abstractmethod
    def infer(self, root: str, existing_names: Optional[set] = None) -> InferenceResult:
        """Return dependencies found from sources/build files, skipping ``existing_names`` (normalized)."""
