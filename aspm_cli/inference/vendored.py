"""Which directories of a tree are vendored packages, shared by every language inferrer."""
from __future__ import annotations

import os
from typing import Iterator, NamedTuple, Optional, Sequence

PRUNE_DIRS = frozenset(
    {".git", ".hg", ".svn", "node_modules", "__pycache__", ".idea", ".vscode", "CMakeFiles", "_deps", ".cache"}
)
VENDOR_DIRS = frozenset(
    {"third_party", "third-party", "thirdparty", "extern", "external", "externals", "vendor", "deps", "ext", "contrib", "3rdparty"}
)
# Directory names that are never a package ("include", "src", ...) even when found under a vendor dir.
GENERIC_DIR_NAMES = frozenset(
    {"include", "includes", "src", "source", "lib", "libs", "bin", "doc", "docs", "test", "tests", "cmake",
     "build", "scripts", "tools", "examples", "samples", "data", "licenses", "license", "patches"}
)
# 3rdparty/python/<pkg>, 3rdparty/perl/<dist>: a folder that groups one ecosystem's packages.
LANGUAGE_CONTAINERS = {"python": "python", "pypi": "python", "pip": "python", "site-packages": "python",
                       "perl": "perl", "cpan": "perl"}
GROUP_CONTAINERS = frozenset({"c", "cpp", "cxx", "native", "js", "javascript", "php", "lua", "java", "ruby", "go"})
_DOC_FILE_PREFIXES = ("readme", "license", "copying", "notice", ".")


class VendoredDir(NamedTuple):
    path: str
    name: str
    language: Optional[str]  # "python" / "perl" when it sits in that ecosystem's container, else None


def _is_container(path: str) -> bool:
    """Only subdirectories (and docs): a real library called go/ or lua/ has files of its own."""
    try:
        entries = list(os.scandir(path))
    except OSError:
        return False
    if any(e.is_file() and not e.name.lower().startswith(_DOC_FILE_PREFIXES) for e in entries):
        return False
    subdirs = [e.name.lower() for e in entries if e.is_dir()]
    return bool(subdirs) and not any(name in GENERIC_DIR_NAMES for name in subdirs)


def _children(directory: str, language: Optional[str]) -> Iterator[VendoredDir]:
    try:
        names = sorted(e.name for e in os.scandir(directory) if e.is_dir())
    except OSError:
        return
    for name in names:
        lower = name.lower()
        path = os.path.join(directory, name)
        if lower in PRUNE_DIRS or lower in GENERIC_DIR_NAMES:
            continue
        if (lower in LANGUAGE_CONTAINERS or lower in GROUP_CONTAINERS) and not os.path.islink(path) and _is_container(path):
            yield from _children(path, LANGUAGE_CONTAINERS.get(lower, language))
            continue
        try:
            if not any(True for _ in os.scandir(path)):
                continue
        except OSError:
            continue
        yield VendoredDir(path, name, language)


NATIVE_BUILD_FILES = ("CMakeLists.txt", "configure", "configure.ac", "configure.in", "meson.build")


def is_native_library(path: str) -> bool:
    return any(os.path.isfile(os.path.join(path, f)) for f in NATIVE_BUILD_FILES)


def iter_vendored_dirs(root: str, skip: Sequence[str] = ()) -> Iterator[VendoredDir]:
    """Every package directory under a vendor dir. ``skip``: relative paths (submodules) not to enter."""
    skip = list(skip)
    for dirpath, dirnames, _files in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in PRUNE_DIRS)
        rel = "" if dirpath == root else os.path.relpath(dirpath, root).replace(os.sep, "/")
        if any(rel == s or rel.startswith(s + "/") for s in skip) or rel.count("/") + (1 if rel else 0) > 4:
            dirnames[:] = []
            continue
        if os.path.basename(dirpath).lower() not in VENDOR_DIRS:
            continue
        yield from _children(dirpath, None)
        dirnames[:] = []  # children of a vendor dir are the deps themselves
