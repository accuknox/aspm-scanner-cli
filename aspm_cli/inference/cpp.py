"""C/C++ dependency inference from source includes and build files.

Evidence, strongest first:
  A  explicit and versioned: CMake FetchContent/ExternalProject/CPM, vcpkg.json overrides,
     .gitmodules + gitlink, MODULE.bazel bazel_dep, Meson wraps
  B  version sniffed from a vendored tree (VERSION file, project(VERSION), header macro)
  C  name only: an #include of a known package, or a version *constraint* (find_package(X 1.2)
     means ">= 1.2", not a resolved version)

Nothing here touches the network or writes into the tree.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
from functools import lru_cache
from typing import Dict, Iterator, List, Optional, Set, Tuple

from aspm_cli.utils.logger import Logger
from aspm_cli.inference.base import (
    CONFIDENCE_A,
    CONFIDENCE_B,
    CONFIDENCE_C,
    SOURCE_BUILD,
    SOURCE_GIT,
    SOURCE_INCLUDE,
    SOURCE_REGISTRY,
    SOURCE_VENDORED,
    InferenceResult,
    InferredDep,
    LanguageInferrer,
    normalize_dep_name,
    strip_url_credentials,
    canonical_version,
    identity_key,
    is_reported,
    normalize_existing,
)
from aspm_cli.inference import perl as perl_packages, python as python_packages
from aspm_cli.inference.vendored import GENERIC_DIR_NAMES, PRUNE_DIRS, VENDOR_DIRS, iter_vendored_dirs

CPP_EXTENSIONS = frozenset(
    {".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".hxx", ".ipp", ".inl", ".cu", ".cuh", ".m", ".mm"}
)
HEADER_EXTENSIONS = frozenset({".h", ".hh", ".hpp", ".hxx", ".ipp", ".inl", ".cuh"})
MAX_SOURCE_BYTES = 1_000_000
MAX_FILES = 50_000
WRAPPER_SUFFIXES = ("-cmake", "_cmake")  # build glue next to a dependency, e.g. contrib/zlib-ng-cmake

# C/C++ standard + POSIX/system header roots that are never third-party dependencies.
_SYSTEM_PREFIXES = (
    "sys/", "linux/", "netinet/", "arpa/", "bits/", "asm/", "asm-generic/", "net/", "mach/", "mach-o/",
    "os/", "cuda", "windows", "dispatch/", "objc/", "sanitizer/", "gnu/", "machine/", "x86intrin", "arm_",
    "emscripten/", "gl/", "gles", "egl/", "opengl/", "android/", "alsa/", "pulse/", "jack/", "coreaudio/",
    "audiotoolbox/", "avfoundation/", "mmdeviceapi", "dsound", "winapi/",
)
_C_STD = frozenset(
    """assert.h complex.h ctype.h errno.h fenv.h float.h inttypes.h iso646.h limits.h locale.h math.h setjmp.h
    signal.h stdalign.h stdarg.h stdatomic.h stdbool.h stddef.h stdint.h stdio.h stdlib.h stdnoreturn.h string.h
    tgmath.h threads.h time.h uchar.h wchar.h wctype.h unistd.h fcntl.h dirent.h pthread.h semaphore.h dlfcn.h
    poll.h pwd.h grp.h regex.h netdb.h termios.h getopt.h libgen.h glob.h fnmatch.h ifaddrs.h syslog.h utime.h
    wordexp.h strings.h search.h langinfo.h nl_types.h spawn.h sched.h mqueue.h ftw.h iconv.h malloc.h alloca.h
    endian.h byteswap.h execinfo.h elf.h link.h ucontext.h mman.h ioctl.h windows.h winsock2.h ws2tcpip.h
    process.h io.h direct.h tchar.h conio.h immintrin.h emmintrin.h xmmintrin.h smmintrin.h arm_neon.h
    Windows.h WinSock2.h""".split()
)

_C_STD_LOWER = frozenset(h.lower() for h in _C_STD) | frozenset(
    """emscripten.h jni.h dos.h intrin.h memory.h crtdbg.h wasm_simd128.h malloc.h stdalign.h cpuid.h
    x86intrin.h arm_acle.h android_native_app_glue.h pthread_np.h kernel.h os.h""".split()
)
_DATA_INCLUDE_SUFFIXES = (".xpm", ".inc", ".def", ".cpp", ".c", ".cc", ".txt", ".bmp", ".png", ".svg")  # textual includes of data/code
_INCLUDE_RE = re.compile(r'^\s*#\s*(?:include|include_next|import)\s*([<"])([^>"\n]+)[>"]', re.MULTILINE)
_BLOCK_COMMENT_RE = re.compile(r"/\*.*?\*/", re.DOTALL)
_LINE_COMMENT_RE = re.compile(r"//[^\n]*")
_IF0_RE = re.compile(r"^\s*#\s*if\s+0\b.*?^\s*#\s*(?:endif|else)\b", re.MULTILINE | re.DOTALL)
_CONFIGURE_NOISE = frozenset({  # configure checks for the platform / libc, not dependencies
    "stdlib", "custom_allocator", "pthreads", "dl", "m", "c", "rt", "socket", "winsock2", "x11", "xext", "xv",
    "xlib_x11", "xlib_xext", "xlib_xv", "xcb_shm", "xcb_shape", "xcb_xfixes", "alsa", "sndio", "oss",
    # platform SDK libraries, not third-party dependencies
    "bcrypt", "ole32", "psapi", "shell32", "vfw32", "user32", "gdi32", "advapi32", "ws2_32", "iokit",
    "securetransport", "camera2ndk", "mediandk", "ohcodec", "opencl", "vdpau", "mmal_core", "mmal", "raw1394",
    "coreservices", "corefoundation", "avfoundation", "videotoolbox", "audiotoolbox", "metal", "mfplat",
})
_VERSION_SUFFIX = (
    r"(?:(?:[-._~]?(?:alpha|beta|preview|pre|rc|dev|post)(?![A-Za-z])(?:[-._]?\d+)?)|(?: (?:alpha|beta|rc)[-. ]?\d+)"
    r"|(?:(?:a|b|p)\d+)|(?:[a-z]{1,2}(?![A-Za-z0-9])))?"
)
_VERSION_RE = re.compile(r"\d+(?:\.\d+)+" + _VERSION_SUFFIX, re.IGNORECASE)
_SEMVER_TAG_RE = re.compile(r"^(?:[A-Za-z][A-Za-z_-]*[-_]?)?v?(\d+(?:[._]\d+)+" + _VERSION_SUFFIX + r")$", re.IGNORECASE)
_SHA_RE = re.compile(r"^[0-9a-f]{40}$")


# CMake find_package() / pkg-config names that are build tools, language runtimes or the platform's own
# facilities, not libraries the product ships against.
_BUILD_TOOL_PACKAGES = frozenset(
    normalize_dep_name(n) for n in """Threads PkgConfig pkg-config Git Doxygen Python Python2 Python3 PythonInterp PythonLibs Perl
    PerlLibs Java JNI CUDA CUDAToolkit OpenMP MPI OpenGL GLUT GLU Sphinx Bison Flex SWIG Ruby CMake Ninja ccache
    Gettext MFC Intl ICONV Iconv LTO Valgrind Coverage Libdl Math Filesystem Backtrace Autotools Autoconf Automake
    Libtool Make Hg Subversion Wget flake8 pylint pytest black mypy clang-tidy clang-format cppcheck PythonExtensions NumPy Cython""".split()
)
_PKGCONFIG_KEYWORDS = frozenset(
    {"REQUIRED", "QUIET", "IMPORTED_TARGET", "GLOBAL", "NO_CMAKE_PATH", "NO_CMAKE_ENVIRONMENT_PATH", "NO_CMAKE_SYSTEM_PATH"}
)
_PKGCONFIG_OPS = frozenset({">=", "<=", "=", ">", "<", "!="})


def _pkgconfig_modules(text: str) -> List[Tuple[str, Optional[str], Optional[str]]]:
    """'gtk+-2.0 >= 2.6.0 pangoft2>=1.38 fontconfig' -> [(name, op, version), ...]. Skips shell/CMake variables."""
    tokens = re.findall(r">=|<=|!=|[<>=]|[^\s<>=,]+", text.replace("[", " ").replace("]", " ").replace('"', " "))
    out: List[Tuple[str, Optional[str], Optional[str]]] = []
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        i += 1
        if tok in _PKGCONFIG_OPS or tok.upper() in _PKGCONFIG_KEYWORDS:
            continue
        if "$" in tok or "(" in tok or ")" in tok or not re.match(r"^[A-Za-z][A-Za-z0-9_.+-]*$", tok):
            # an unresolvable name ($webkitgtk, gstreamer-$VER): drop it together with its version constraint
            if i + 1 < len(tokens) and tokens[i] in _PKGCONFIG_OPS and re.match(r"^\d", tokens[i + 1]):
                i += 2
            continue
        op = ver = None
        if i + 1 < len(tokens) and tokens[i] in _PKGCONFIG_OPS and re.match(r"^\d", tokens[i + 1]):
            op, ver = tokens[i], tokens[i + 1]
            i += 2
        out.append((tok, op, ver))
    return out


def _clean_library_name(name: str) -> str:
    """libsecret-1 -> libsecret, gspell-1 -> gspell; a trailing API version is not part of the library name."""
    return re.sub(r"(?:[-_]\d+(?:\.\d+)*)$", "", name.strip()).rstrip("+-_").lower()


def _balanced(text: str, open_index: int) -> str:
    """Text inside the parenthesis that opens at ``open_index`` (nested parens and [quotes] included)."""
    depth = 0
    for i in range(open_index, min(len(text), open_index + 4000)):
        if text[i] == "(":
            depth += 1
        elif text[i] == ")":
            depth -= 1
            if depth == 0:
                return text[open_index + 1:i]
    return text[open_index + 1:open_index + 4000]


def _split_top_level(body: str) -> List[str]:
    """Split on commas that are not inside (), [] — autoconf macro arguments."""
    parts: List[str] = []
    depth = 0
    cur: List[str] = []
    for ch in body:
        if ch in "([":
            depth += 1
        elif ch in ")]":
            depth -= 1
        if ch == "," and depth == 0:
            parts.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
    parts.append("".join(cur))
    return [p.strip() for p in parts]


@lru_cache(maxsize=1)
def _load_header_map() -> Dict[str, dict]:
    path = os.path.join(os.path.dirname(__file__), "header_map.json")
    with open(path, "r", encoding="utf-8") as handle:
        return json.load(handle)["packages"]


@lru_cache(maxsize=1)
def _header_index() -> Tuple[Dict[str, str], List[Tuple[str, str]]]:
    """(exact header -> package, [(dir prefix, package)] longest first)."""
    exact: Dict[str, str] = {}
    prefixes: List[Tuple[str, str]] = []
    for pkg, meta in _load_header_map().items():
        for header in meta.get("headers", []):
            key = header.lower()
            if key.endswith("*"):  # "SDL_*" = any header starting with "SDL_"
                prefixes.append((key[:-1], pkg))
            elif key.endswith("/"):
                prefixes.append((key, pkg))
            else:
                exact[key] = pkg
    prefixes.sort(key=lambda item: -len(item[0]))
    return exact, prefixes


@lru_cache(maxsize=1)
def _alias_index() -> Dict[str, str]:
    """normalized alias / package / conan / vcpkg name -> package key."""
    index: Dict[str, str] = {}
    for pkg, meta in _load_header_map().items():
        for name in [pkg, meta.get("conan"), meta.get("vcpkg"), *meta.get("aliases", [])]:
            if name:
                index.setdefault(normalize_dep_name(name), pkg)
    return index


def known_package(name: str) -> Optional[str]:
    key = normalize_dep_name(name)
    found = _alias_index().get(key)
    if found is None and re.match(r"^qt[56]\w*$", key):  # Qt5Widgets, Qt6Network, qt5-qtbase ...
        return "qt"
    return found


_QT_MODULE_RE = re.compile(r"^Qt[A-Z0-9]\w*/")  # QtWidgets/QApplication, QtCore/qglobal.h
_QT_CLASS_RE = re.compile(r"^Q(?:t)?[A-Z][A-Za-z0-9]+$")  # #include <QApplication> (extension-less Qt class header)


def package_for_header(include_path: str) -> Optional[str]:
    if _QT_MODULE_RE.match(include_path) or _QT_CLASS_RE.match(include_path):
        return "qt"
    exact, prefixes = _header_index()
    key = include_path.lower()
    if key in exact:
        return exact[key]
    for prefix, pkg in prefixes:
        if key.startswith(prefix):
            return pkg
    return None


# Platform SDK headers: part of the operating system's development kit, not a dependency of the product.
_APPLE_SDK_PREFIXES = (
    "corefoundation/", "coregraphics/", "coretext/", "coreservices/", "applicationservices/", "appkit/",
    "foundation/", "cocoa/", "carbon/", "iokit/", "security/", "quicktime/", "uikit/", "opengles/", "glkit/",
    "avkit/", "quartzcore/", "libkern/", "kernel/", "systemconfiguration/", "coremedia/", "corevideo/",
    "videotoolbox/", "metal/", "metalkit/", "cygwin/", "wrl/",
)
_APPLE_SDK_HEADERS = frozenset(
    """targetconditionals.h availability.h availabilitymacros.h crt_externs.h codefragments.h qtml.h xtonx.h
    cxxabi.h features.h sgtty.h termio.h stat.h types.h in.h socket.h values.h xlocale.h sysent.h
    ac_nonexistent.h _mingw.h w32api.h gl.h""".split()
)
_WINDOWS_SDK_RE = re.compile(
    r"^(?:win[a-z0-9_]*|ole[a-z0-9_]*|atl[a-z0-9_]*|afx[a-z0-9_]*|d2d1[a-z0-9_]*|d3d[a-z0-9_]*|dxgi[a-z0-9_]*|"
    r"dwm[a-z0-9_]*|dwrite|mfapi|mfidl|mfobjects|mfreadwrite|shlwapi|shellapi|shlobj|shlobj_core|shldisp|shlguid|"
    r"shobjidl|shtypes|knownfolders|propsys|propvarutil|commctrl|commdlg|mmsystem|mmreg|mmeapi|initguid|"
    r"imagehlp|gdiplus|richedit|richole|tlhelp32|ras|raserror|ddeml|regstr|functiondiscoverykeys|wtypes|unknwn|"
    r"rpc[a-z0-9_]*|uxtheme|vssym32|tmschema|uiautomation[a-z0-9_]*|roapi|objbase|objidl|oaidl|ocidl|"
    r"exdisp|exdispid|mshtml|docobj|servprov|prsht|lm|lmcons|tom|eh|mswsock|iphlpapi|setupapi|cfgmgr32|devguid|"
    r"dbt|psapi|pdh|sddl|aclapi|comdef|wbemidl|urlmon|wintrust|wincrypt|versionhelpers|powrprof|strsafe|"
    r"audioclient|audiopolicy|endpointvolume|devicetopology|bcrypt|ncrypt|wlanapi|ntsecapi|sspi|userenv|taskschd|"
    r"shfolder|sherrors|cderr)\.h$"
)


def is_system_header(include_path: str) -> bool:
    key = include_path.lower()
    base = key.rsplit("/", 1)[-1]
    if _QT_CLASS_RE.match(include_path):
        return False  # <QApplication> is Qt, not the C++ standard library
    if "/" not in key and "." not in base:
        return True  # extension-less => C++ standard library (<vector>, <string>, ...)
    if "/" not in key and (key in _C_STD_LOWER or key in _APPLE_SDK_HEADERS or _WINDOWS_SDK_RE.match(key)):
        return True
    # Apple's WebKit/ and JavaScriptCore/ frameworks differ from WebKitGTK's webkit/webkit.h only by case.
    if include_path.startswith(("WebKit/", "JavaScriptCore/")):
        return True
    return key.startswith(_SYSTEM_PREFIXES) or key.startswith(_APPLE_SDK_PREFIXES)


def is_system_package(name: str) -> bool:
    """True for an operating-system / desktop library (X11, GTK, glib ...) whose name a repository directory
    may share without being that library."""
    pkg = known_package(name)
    return bool(pkg and _load_header_map()[pkg].get("system"))


# ---- platform / toolchain components ------------------------------------------------------------------
# The standard library, libc, the OS SDKs and the build tools are things the product depends on too. They are
# reported as one versionless component per family (not one per header) and marked with accuknox:category so a
# consumer can filter them. ACCUKNOX_INFER_PLATFORM=off drops them.
PLATFORM_FAMILIES: Dict[str, Tuple[str, str]] = {
    "cpp-standard-library": ("language-runtime", "C++ standard library (libstdc++, libc++ or the MSVC STL, depending on the toolchain)"),
    "c-standard-library": ("language-runtime", "ISO C standard library headers"),
    "posix-libc": ("platform-sdk", "POSIX / C library services (glibc, musl, BSD libc, libSystem): sockets, threads, dlopen, iconv ..."),
    "linux-kernel-headers": ("platform-sdk", "Linux kernel userspace API headers"),
    "windows-sdk": ("platform-sdk", "Windows SDK (Win32 API, COM, shell) and the Microsoft C runtime"),
    "apple-sdk": ("platform-sdk", "Apple platform SDK (Cocoa, CoreFoundation, Mach, libdispatch ...)"),
    "android-ndk": ("platform-sdk", "Android NDK (JNI, NDK system libraries)"),
    "emscripten-sdk": ("platform-sdk", "Emscripten / WebAssembly SDK"),
    "cuda-toolkit": ("platform-sdk", "NVIDIA CUDA toolkit"),
    "compiler-runtime": ("language-runtime", "Compiler intrinsics, ABI and sanitizer runtime headers"),
}
_C99_HEADERS = frozenset(
    """assert.h complex.h ctype.h errno.h fenv.h float.h inttypes.h iso646.h limits.h locale.h math.h setjmp.h
    signal.h stdalign.h stdarg.h stdatomic.h stdbool.h stddef.h stdint.h stdio.h stdlib.h stdnoreturn.h string.h
    tgmath.h threads.h time.h uchar.h wchar.h wctype.h""".split()
)
_WINDOWS_CRT_HEADERS = frozenset(
    "windows.h winsock2.h ws2tcpip.h process.h io.h direct.h tchar.h conio.h dos.h crtdbg.h _mingw.h w32api.h".split()
)
_APPLE_ONLY_HEADERS = frozenset(
    "targetconditionals.h availability.h availabilitymacros.h crt_externs.h codefragments.h qtml.h xtonx.h".split()
)
_COMPILER_HEADERS = frozenset(
    """immintrin.h emmintrin.h xmmintrin.h smmintrin.h arm_neon.h arm_acle.h intrin.h cpuid.h x86intrin.h cxxabi.h
    wasm_simd128.h""".split()
)
_PROBE_HEADERS = frozenset({"ac_nonexistent.h"})  # autoconf's "does the compiler reject a missing header" probe
_LIBC_LIBS = frozenset(
    normalize_dep_name(n) for n in "c m dl rt pthread pthreads threads libdl math socket nsl resolv posix4 util crypt "
    "iconv intl backtrace gen thread".split()
)
_CPP_LIBS = frozenset(normalize_dep_name(n) for n in "filesystem stdc++ stdcxx libstdc++ libc++ atomic".split())
_WINDOWS_LIBS = frozenset(
    normalize_dep_name(n) for n in """bcrypt ole32 psapi shell32 vfw32 user32 gdi32 advapi32 ws2_32 winsock2 mfc msvcrt
    winmm comctl32 comdlg32 oleaut32 uuid version shlwapi wininet winspool rpcrt4 crypt32 setupapi imm32 uxtheme dwmapi
    mfplat""".split()
)
_APPLE_LIBS = frozenset(
    normalize_dep_name(n) for n in """iokit securetransport coreservices corefoundation avfoundation videotoolbox
    audiotoolbox metal coremedia corevideo cocoa appkit foundation security carbon coregraphics coretext""".split()
)
_ANDROID_LIBS = frozenset(normalize_dep_name(n) for n in "camera2ndk mediandk ohcodec android log".split())
_CUDA_LIBS = frozenset(normalize_dep_name(n) for n in "CUDA CUDAToolkit cudart cublas cufft".split())
_TOOL_NAMES = {"pkgconfig": "pkg-config", "pythoninterp": "python", "pythonlibs": "python", "pythonextensions": "python",
               "perllibs": "perl", "jni": "java"}


def platform_enabled() -> bool:
    return os.environ.get("ACCUKNOX_INFER_PLATFORM", "on").strip().lower() not in ("0", "off", "false", "no")


def platform_family(include_path: str) -> Optional[str]:
    """Family of a system / standard / SDK header, or None for a probe that is not a header at all."""
    key = include_path.lower()
    base = key.rsplit("/", 1)[-1]
    if key in _PROBE_HEADERS:
        return None
    if "/" not in key and "." not in base:
        return "cpp-standard-library"
    if key in _C99_HEADERS:
        return "c-standard-library"
    if key.startswith("cuda"):
        return "cuda-toolkit"
    if key.startswith("android/") or key in ("jni.h", "android_native_app_glue.h"):
        return "android-ndk"
    if key.startswith("emscripten/") or key == "emscripten.h":
        return "emscripten-sdk"
    if key.startswith(("sanitizer/", "x86intrin", "arm_")) or key in _COMPILER_HEADERS:
        return "compiler-runtime"
    if key.startswith(("linux/", "asm/", "asm-generic/")):
        return "linux-kernel-headers"
    if (key in _WINDOWS_CRT_HEADERS or _WINDOWS_SDK_RE.match(key) or key.startswith(("windows", "winapi/", "cygwin/", "wrl/"))
            or base.startswith(("mmdeviceapi", "dsound"))):
        return "windows-sdk"
    if (key.startswith(_APPLE_SDK_PREFIXES + ("mach/", "mach-o/", "dispatch/", "objc/", "os/", "coreaudio/", "audiotoolbox/",
                                              "avfoundation/")) or key in _APPLE_ONLY_HEADERS):
        return "apple-sdk"
    return "posix-libc"


def platform_library(name: str) -> Optional[Tuple[str, str]]:
    """Classify a library named by a build file: ('family', <family>) | ('tool', <name>) | ('system', <name>)."""
    key = normalize_dep_name(name)
    if key in _LIBC_LIBS:
        return "family", "posix-libc"
    if key in _CPP_LIBS:
        return "family", "cpp-standard-library"
    if key in _WINDOWS_LIBS:
        return "family", "windows-sdk"
    if key in _APPLE_LIBS:
        return "family", "apple-sdk"
    if key in _ANDROID_LIBS:
        return "family", "android-ndk"
    if key in _CUDA_LIBS:
        return "family", "cuda-toolkit"
    if key in _BUILD_TOOL_PACKAGES:
        return "tool", _TOOL_NAMES.get(key, name.strip().lower())
    if key in _CONFIGURE_NOISE:
        return "system", _clean_library_name(name)
    return None


@lru_cache(maxsize=1)
def _not_on_conan_center() -> frozenset:
    return frozenset(
        normalize_dep_name(meta["conan"]) for meta in _load_header_map().values() if meta.get("registry") is False
    )


def _conan_purl(name: str, version: Optional[str]) -> str:
    """pkg:conan/..., except for packages marked ``"registry": false`` in the header map: those are not on
    Conan Center, so a conan purl would be a claim we cannot back (and could match the wrong advisories)."""
    kind = "generic" if normalize_dep_name(name) in _not_on_conan_center() else "conan"
    return f"pkg:{kind}/{name}@{version}" if version else f"pkg:{kind}/{name}"


def canonical_conan_purl(purl: str) -> str:
    """pkg:conan/curl@7.87.0 -> pkg:conan/libcurl@7.87.0: advisories are filed under the Conan Center recipe name."""
    match = re.match(r"^pkg:conan/([^/@?#]+)(@[^?#]+)?$", purl or "")
    pkg = known_package(match.group(1)) if match else None
    if not pkg:
        return purl
    recipe = _load_header_map()[pkg]["conan"]
    if normalize_dep_name(recipe) in _not_on_conan_center():
        return purl
    return f"pkg:conan/{recipe}{match.group(2) or ''}"


def _generic_purl(name: str, version: Optional[str], vcs_url: Optional[str] = None) -> str:
    purl = f"pkg:generic/{name}" + (f"@{version}" if version else "")
    if vcs_url:
        purl += "?vcs_url=" + vcs_url.replace("&", "%26")
    return purl


def _git_purl(name: str, version: Optional[str], url: Optional[str]) -> Tuple[str, Optional[str]]:
    """Purl for a git-sourced dependency; github.com remotes get pkg:github, others pkg:generic."""
    clean = strip_url_credentials(url or "") if url else ""
    match = re.match(r"^(?:https?://|git@|ssh://git@)?github\.com[/:]([^/]+)/([^/]+?)(?:\.git)?/?$", clean)
    if match:
        return f"pkg:github/{match.group(1).lower()}/{match.group(2).lower()}" + (f"@{version}" if version else ""), clean
    return _generic_purl(name, version, clean or None), clean or None


def _tag_version(ref: Optional[str]) -> Optional[str]:
    """A release-looking tag (v1.2.3, zlib-1.2.11, release-1.2) -> '1.2.3'; branches/SHAs -> None."""
    if not ref:
        return None
    match = _SEMVER_TAG_RE.match(ref.strip())
    return match.group(1).replace("_", ".") if match else None


def _strip_comments(text: str) -> str:
    text = _BLOCK_COMMENT_RE.sub(" ", text)
    text = _IF0_RE.sub("\n", text)
    return _LINE_COMMENT_RE.sub("", text)


def _read_text(path: str, limit: int = MAX_SOURCE_BYTES) -> Optional[str]:
    try:
        if os.path.getsize(path) > limit:
            return None
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            return handle.read()
    except OSError:
        return None


def _walk(root: str) -> Iterator[Tuple[str, List[str]]]:
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = [d for d in dirnames if d not in PRUNE_DIRS]
        yield dirpath, filenames


def _rel(root: str, path: str) -> str:
    return os.path.relpath(path, root).replace(os.sep, "/")


def _in_vendor(rel_path: str) -> Optional[str]:
    """Name of the vendored dependency a path lives in (third_party/<name>/...), else None."""
    parts = rel_path.split("/")
    for i, part in enumerate(parts[:-1]):
        if part.lower() in VENDOR_DIRS and i + 1 < len(parts) - 1:
            return parts[i + 1]
    return None


def _submodule_paths(root: str) -> List[str]:
    text = _read_text(os.path.join(root, ".gitmodules"), 256_000) or ""
    return [m.group(1).strip().strip("/") for m in re.finditer(r"^\s*path\s*=\s*(\S+)", text, re.MULTILINE)]


def _in_dependency(rel_path: str, submodule_paths: List[str]) -> bool:
    """True for a file that belongs to a vendored dependency or a submodule, not to the project itself."""
    if _in_vendor(rel_path):
        return True
    return any(rel_path == sp or rel_path.startswith(sp + "/") for sp in submodule_paths)


_PART_TOKENS = frozenset({"MAJOR", "MINOR", "PATCH", "MICRO", "BUILD", "REVISION"})
_PART_ORDER = ("MAJOR", "MINOR", "PATCH", "MICRO", "BUILD", "REVISION")
_PART_DEF_RE = re.compile(
    r'(?:^[ \t]*#[ \t]*define[ \t]+|^[ \t]*set[ \t]*\([ \t]*)([A-Za-z_][A-Za-z0-9_]*)[ \t]+"?(\d{1,4})"?[ \t]*\)?[ \t]*(?=$|//|/\*|#)',
    re.MULTILINE | re.IGNORECASE,
)
_VERSION_MACRO_RE = re.compile(
    r'^\s*#\s*define\s+([A-Za-z_]\w*VER(?:SION)?\w*)\s+"?[^"\n]*?(\d+(?:\.\d+)+' + _VERSION_SUFFIX + r')',
    re.MULTILINE | re.IGNORECASE,
)
# FOO_VERSION "1.0 Alpha-1" / "8.6p1" / "v551": the release string exactly as the library spells it
_VERSION_LITERAL_RE = re.compile(
    r'^\s*#\s*define\s+([A-Za-z_]\w*VERSION(?:_STRING|_STR|_TEXT)?)\s+"(v?\d[0-9A-Za-z._+~-]{0,30}(?: (?:alpha|beta|rc)[-. ]?\d+)?)"',
    re.MULTILINE | re.IGNORECASE,
)
_PORTABLE_RE = re.compile(r'^\s*#\s*define\s+\w+_PORTABLE\s+"(p\d+)"', re.MULTILINE)
# jquery-ui-1.13.1, libxml2-2.9.12, boost_1_63_0: the folder states the version, it is not part of the name
_DIR_VERSION_RE = re.compile(
    r"^(?P<name>.*?[A-Za-z0-9+])[-_]v?(?P<version>\d+(?:[._]\d+)+(?:[a-z]{1,2}|[-._]?(?:alpha|beta|rc)\d*)?)$", re.IGNORECASE
)
_CMAKE_VERSION_SET_RE = re.compile(
    r'^\s*set\s*\(\s*(\w*VERSION\w*)\s+"?(\d+(?:\.\d+)+)"?\s*\)', re.MULTILINE | re.IGNORECASE
)
_NOT_A_LIBRARY_VERSION = frozenset(
    {"CMAKE", "COMPILER", "MSVC", "CXX", "ABI", "MIN", "MINIMUM", "REQUIRED", "STD", "HOST", "SYSTEM"}
)
_README_VERSION_RE = re.compile(r"^[\s#*_>-]*version\s*[:=]?\s*v?(\d+\.\d+(?:\.\d+)+)", re.IGNORECASE | re.MULTILINE)


def _name_variants(name: str) -> List[str]:
    base = normalize_dep_name(name)
    variants = [base]
    if base.startswith("lib") and len(base) > 6:
        variants.append(base[3:])
    return variants


def _identifier_matches(identifier: str, variants: List[str]) -> bool:
    flat = re.sub(r"[^a-z0-9]", "", identifier.lower())
    return any(v and v.replace("-", "").replace("_", "") in flat for v in variants)


def _usable_identifier(identifier: str) -> bool:
    return not any(token in _NOT_A_LIBRARY_VERSION for token in identifier.upper().split("_"))


def _version_from_parts(text: str, variants: List[str]) -> Optional[str]:
    """Assemble MAJOR/MINOR/PATCH from separate #define / set() lines (FOO_VERSION_MAJOR, FOO_MAJOR_VERSION...)."""
    groups: Dict[str, Dict[str, str]] = {}
    for match in _PART_DEF_RE.finditer(text):
        tokens = match.group(1).upper().split("_")
        parts = [t for t in tokens if t in _PART_TOKENS]
        if len(parts) != 1 or not _usable_identifier(match.group(1)):
            continue
        key = "_".join(t for t in tokens if t not in _PART_TOKENS)
        groups.setdefault(key, {}).setdefault(parts[0], match.group(2))
    candidates = []
    for key, found in groups.items():
        if "MAJOR" not in found or "MINOR" not in found:
            continue
        numbers = [found[p] for p in _PART_ORDER if p in found]
        candidates.append((0 if _identifier_matches(key, variants) else 1, ".".join(numbers[:3])))
    return min(candidates)[1] if candidates else None


def _version_from_macros(text: str, variants: List[str]) -> Optional[str]:
    """A single version macro, preferring one whose identifier names the library (ZLIBNG_VERSION over ZLIB_VERSION)."""
    matches = [(i, v) for i, v in _VERSION_MACRO_RE.findall(_strip_comments(text)) if _usable_identifier(i)]
    if not matches:
        return None
    named = [m for m in matches if _identifier_matches(m[0], variants)]
    return (named or matches)[0][1]


def _version_from_cmake(text: str, variants: List[str]) -> Optional[str]:
    match = re.search(r"project\s*\([^)]*?\bVERSION\s+(\d+(?:\.\d+)+)", text, re.IGNORECASE | re.DOTALL)
    if match:
        return match.group(1)
    literal = [(i, v) for i, v in _CMAKE_VERSION_SET_RE.findall(text) if _usable_identifier(i)]
    if literal:
        named = [m for m in literal if _identifier_matches(m[0], variants) or m[0].upper() == "VERSION"]
        if named:
            return named[0][1]
    return _version_from_parts(text, variants)


def _candidate_files(directory: str, variants: List[str]) -> List[str]:
    """Header-ish files likely to carry the library's version, shallowest first."""
    found: List[Tuple[int, str]] = []
    for dirpath, dirnames, filenames in os.walk(directory):
        dirnames[:] = [d for d in dirnames if d not in PRUNE_DIRS and d not in ("test", "tests", "doc", "docs", "examples")]
        depth = dirpath[len(directory):].count(os.sep)
        if depth > 3:
            dirnames[:] = []
            continue
        for fname in filenames:
            lower = fname.lower()
            for suffix in (".in", ".cmakein", ".cmake"):  # zlib.h.in, config.h.cmake.in
                if lower.endswith(suffix):
                    lower = lower[: -len(suffix)]
            stem, ext = os.path.splitext(lower)
            if ext not in HEADER_EXTENSIONS:
                continue
            stem_n = normalize_dep_name(stem.split(".")[0])
            related = len(stem_n) >= 3 and any(v.startswith(stem_n) or stem_n.startswith(v) or v.endswith(stem_n) for v in variants)
            parent = normalize_dep_name(os.path.basename(dirpath))
            in_named_dir = len(parent) >= 3 and any(parent == v or parent.endswith(v) for v in variants)
            if "version" in stem or "config" in stem or related or in_named_dir:
                found.append((depth, os.path.join(dirpath, fname)))
    found.sort()
    return [path for _depth, path in found[:60]]


def _sniff_structured(directory: str, name: str) -> Optional[str]:
    """Best-effort version of a vendored tree.

    Order: VERSION file, CMake (project(VERSION)/set(X_VERSION)/MAJOR-MINOR parts), version headers
    (single macro or MAJOR/MINOR/PATCH parts, also *.h.in), a "<lib> version X.Y.Z" header banner, README "Version:".
    """
    variants = _name_variants(name)
    for fname in ("VERSION", "VERSION.txt", "version.txt", ".version"):
        text = _read_text(os.path.join(directory, fname), 4096)
        if text:
            match = _VERSION_RE.search(text)
            if match:
                return match.group(0)
    cmake = _read_text(os.path.join(directory, "CMakeLists.txt"), 512_000)
    if cmake:
        found = _version_from_cmake(cmake, variants)
        if found:
            return found
    autoconf = _read_text(os.path.join(directory, "configure.ac"), 256_000)
    init = re.search(r"AC_INIT\(\s*\[?\s*([A-Za-z0-9_.+-]+)\]?\s*,\s*\[?\s*(\d+\.\d+(?:\.\d+)*)", autoconf or "")
    if init and _identifier_matches(init.group(1), variants):
        return init.group(2)
    headers = _candidate_files(directory, variants)
    banner = re.compile(r"\b(?:%s)\s+version\s+v?(\d+\.\d+(?:\.\d+)+)" % "|".join(re.escape(v) for v in variants), re.IGNORECASE)
    # Gather every candidate, then prefer one that names the library, then the most specific (most components).
    candidates: List[Tuple[int, int, int, str]] = []  # (unnamed?, -components, order, version)
    for order, path in enumerate(headers):
        text = _read_text(path, 256_000)
        if not text:
            continue
        code = _strip_comments(text)
        portable = _PORTABLE_RE.search(code)  # OpenSSH: SSH_VERSION "OpenSSH_8.6" + SSH_PORTABLE "p1"
        for identifier, found in _VERSION_MACRO_RE.findall(code):
            if _usable_identifier(identifier):
                if portable and portable.group(1) not in found:
                    found += portable.group(1)
                named = _identifier_matches(identifier, variants)
                candidates.append((0 if named else 1, -(found.count(".") + 1), order, found))
        parts = _version_from_parts(text, variants)
        if parts:
            candidates.append((1, -(parts.count(".") + 1), order, parts))
        match = banner.search(text[:4096])
        if match:
            candidates.append((0, -(match.group(1).count(".") + 1), order, match.group(1)))
    if candidates:
        return min(candidates)[3]
    try:
        entries = sorted(os.listdir(directory))
    except OSError:
        entries = []
    for entry in entries:
        if entry.lower().startswith("readme"):
            text = _read_text(os.path.join(directory, entry), 8192)
            match = _README_VERSION_RE.search(text) if text else None
            if match:
                return match.group(1)
    return None


def _numeric_core(version: str) -> str:
    match = re.match(r"v?(\d+(?:\.\d+)*)", version.strip(), re.IGNORECASE)
    return canonical_version(match.group(1)) if match else ""


def _is_placeholder(version: Optional[str]) -> bool:
    return bool(version) and not _numeric_core(version).strip("0.")  # project(x VERSION 0.0.0)


def _refines(detailed: str, plain: str) -> bool:
    """``detailed`` is ``plain`` spelled out: 8.6p1 / 8.6.0, 1.0.2zd / 1.0.2, 2.0.0beta11 / 2.0.0."""
    a, b = _numeric_core(detailed), _numeric_core(plain)
    return bool(a and b) and (a == b or a.startswith(b + "."))


def _named_literal(directory: str, variants: List[str]) -> Optional[str]:
    for path in _candidate_files(directory, variants):
        text = _read_text(path, 256_000)
        if not text:
            continue
        code = _strip_comments(text)
        for identifier, found in _VERSION_LITERAL_RE.findall(code):
            digits = found.lstrip("vV")
            if (_usable_identifier(identifier) and _identifier_matches(identifier, variants)
                    and ("." in digits or len(digits) >= 3) and not _is_placeholder(found)):
                portable = _PORTABLE_RE.search(code)
                return found + (portable.group(1) if portable and portable.group(1) not in found else "")
    return None


def _manifest_version(directory: str) -> Optional[str]:
    for fname in ("package.json", "composer.json"):
        text = _read_text(os.path.join(directory, fname), 256_000)
        if text:
            try:
                version = json.loads(text).get("version")
            except (ValueError, AttributeError):
                continue
            if isinstance(version, str) and re.match(r"^v?\d", version) and not _is_placeholder(version):
                return version.strip()
    return None


def sniff_vendored_version(directory: str, name: str) -> Optional[str]:
    """Best-effort version of a vendored tree.

    package.json / composer.json, then build files and headers. A version string that names the library
    ("1.0.2zd") wins over the numeric one a build file can express (project(VERSION 1.0.2)).
    """
    declared = _manifest_version(directory)
    if declared:
        return declared
    variants = _name_variants(name)
    literal = _named_literal(directory, variants)
    structured = _sniff_structured(directory, name)
    if _is_placeholder(structured):
        structured = None
    if literal and (not structured or _refines(literal, structured)):
        return literal
    return structured


def _any_named_macro(text: str, variants: List[str]) -> bool:
    return any(_identifier_matches(i, variants) and _usable_identifier(i) for i, _v in _VERSION_MACRO_RE.findall(_strip_comments(text)))


def _is_ci_or_docker(rel: str, lower: str) -> bool:
    if lower.startswith("dockerfile") or lower.endswith(".dockerfile") or lower == "jenkinsfile":
        return True
    if lower in (".gitlab-ci.yml", "azure-pipelines.yml", "azure-pipelines.yaml", "bitbucket-pipelines.yml"):
        return True
    return lower.endswith((".yml", ".yaml")) and (rel.startswith(".github/workflows/") or rel.startswith(".circleci/"))


_INSTALLERS = {  # tool -> subcommands that install
    "apt-get": {"install"}, "apt": {"install"}, "apk": {"add"}, "yum": {"install"}, "dnf": {"install"},
    "brew": {"install"}, "vcpkg": {"install"}, "conan": {"install", "create", "download", "lock"},
}
_INSTALL_RE = re.compile(r"(?:^|[\s;&|(`'\"])(apt-get|apt|apk|yum|dnf|brew|vcpkg|conan)\s+([a-z]+)\b([^\n;&|`'\"]*)")
_CLI_ONLY_BREW = frozenset({"curl", "wget"})
_CONAN_REF_RE = re.compile(r"^([a-z0-9_.+-]+)/(\d+(?:\.\d+)+[a-z]?)(?:[@#%].*)?$")


def _system_package_name(token: str) -> Tuple[str, Optional[str]]:
    """'libssl-dev=1.1.1f-1ubuntu2:amd64' -> ('libssl-dev', '1.1.1f-1ubuntu2')."""
    name, _, version = token.partition("=")
    name = name.split(":", 1)[0].split("@", 1)[0]  # arch suffix, brew 'openssl@3'

    return name, (version.split(":", 1)[0] or None) if version else None


def _known_from_package_name(name: str) -> Optional[str]:
    """Match a distro/brew/vcpkg package name ('libboost-all-dev', 'libpng-dev') to a known package."""
    base = name.lower()
    variants = [base]
    stripped = re.sub(r"-(?:dev|devel|dbg|static)$", "", base)
    variants.append(stripped)
    for v in (stripped, base):
        if v.startswith("lib"):
            variants.append(v[3:])
    variants.extend(v.split("-", 1)[0] for v in list(variants) if "-" in v)
    for v in variants:
        pkg = known_package(v) or known_package(re.sub(r"\d+$", "", v))
        if pkg:
            return pkg
    return None


class CppInferrer(LanguageInferrer):
    language = "cpp"

    # ---- public API -------------------------------------------------------------------------
    def detect(self, root: str) -> bool:
        for _dirpath, filenames in _walk(root):
            if any(os.path.splitext(f)[1].lower() in CPP_EXTENSIONS for f in filenames):
                return True
            if "CMakeLists.txt" in filenames or "meson.build" in filenames:
                return True
        return False

    def infer(self, root: str, existing_names: Optional[Set[str]] = None) -> InferenceResult:
        root = os.path.abspath(root)
        self._root = root
        result = InferenceResult()
        found: Dict[str, InferredDep] = {}

        def add(dep: InferredDep) -> None:
            key = normalize_dep_name(dep.name)
            current = found.get(key)
            if (current is not None and dep.version and current.version and dep.source == current.source == SOURCE_VENDORED
                    and canonical_version(dep.version) != canonical_version(current.version)):
                key = f"{key}@{canonical_version(dep.version)}"  # a second copy at another release
                current = found.get(key)
            if current is None:
                found[key] = dep
                return
            # Keep the stronger evidence (A beats B beats C; resolved version beats none).
            rank = {CONFIDENCE_A: 0, CONFIDENCE_B: 1, CONFIDENCE_C: 2}
            if (rank[dep.confidence], dep.version is None) < (rank[current.confidence], current.version is None):
                dep.evidence = list(dict.fromkeys(dep.evidence + current.evidence))
                found[key] = dep
            else:
                current.evidence = list(dict.fromkeys(current.evidence + dep.evidence))

        all_files: Dict[str, List[str]] = {}  # basename -> [rel paths], for first-party resolution
        source_files: List[str] = []
        self._dir_names: Set[str] = set()
        for dirpath, filenames in _walk(root):
            self._dir_names.add(os.path.basename(dirpath).lower())
            for fname in filenames:
                full = os.path.join(dirpath, fname)
                rel = _rel(root, full)
                all_files.setdefault(fname, []).append(rel)
                if os.path.splitext(fname)[1].lower() in CPP_EXTENSIONS and len(source_files) < MAX_FILES:
                    source_files.append(rel)

        submodules = _submodule_paths(root)
        self._self_names = self._self_names_for(root)
        self._configure_libs = self._custom_configure(root)
        for dep in self._build_file_deps(root, submodules):
            add(dep)
        for dep in self._vendored_deps(root, source_files, submodules):
            add(dep)
        self._include_deps(root, source_files, all_files, result, add, submodules)

        existing = dict(normalize_existing(existing_names))
        for key, versions in list(existing.items()):  # "curl" reported elsewhere is our "libcurl"
            pkg = known_package(key) if ":" not in key else None
            if pkg:
                alias = normalize_dep_name(_load_header_map()[pkg]["conan"])
                existing[alias] = existing.get(alias, set()) | versions
        # A repo that ships a package's own header directory (opencv2/, libavcodec/) *is* that package.
        for key, dep in list(found.items()):
            if dep.source != SOURCE_VENDORED and dep.kind != "submodule" and self._ships_own_headers(dep.name):
                del found[key]
        self._apply_build_versions(root, found)
        # A concrete implementation (libjpeg-turbo) makes the versionless API it implements (jpeglib.h) redundant.
        for dep in list(found.values()):
            pkg = known_package(dep.name)
            for implemented in (_load_header_map()[pkg].get("implements", []) if pkg else []):
                other = found.get(normalize_dep_name(_load_header_map()[implemented]["conan"]))
                if other is not None and other.version is None and other.source == SOURCE_INCLUDE and dep.version:
                    del found[normalize_dep_name(other.name)]
        result.files_scanned = len(source_files)
        result.deps = sorted(
            (d for d in found.values() if not is_reported(identity_key(d.name), d.version if d.source == SOURCE_VENDORED else None, existing)),
            key=lambda d: (d.confidence, d.name.lower(), d.version or "")
        )
        return result

    @staticmethod
    def _apply_build_versions(root: str, found: Dict[str, InferredDep]) -> None:
        """Fill versions of otherwise versionless system dependencies from a build that exists (or a sandboxed
        CMake configure). Never overrides a version the repository itself states, and never touches vendored trees
        (the build may have used the vendored copy rather than the host's)."""
        from aspm_cli.inference import buildprobe

        wanted = [d for d in found.values() if d.version is None and d.source != SOURCE_VENDORED]
        if not wanted:
            return
        versions = buildprobe.collect_build_versions(root, Logger.get_logger())
        for dep in wanted:
            hit = versions.get(normalize_dep_name(dep.name))
            if not hit:
                continue
            version, evidence, origin = hit
            dep.version = version
            dep.confidence = CONFIDENCE_B
            dep.source = SOURCE_BUILD
            dep.purl = _conan_purl(dep.name, version) if dep.ecosystem == "conan" else _generic_purl(dep.name, version)
            dep.evidence = list(dict.fromkeys([*dep.evidence, f"{evidence} ({origin})"]))

    def _ships_own_headers(self, name: str) -> bool:
        pkg = known_package(name)
        if not pkg:
            return False
        if _load_header_map()[pkg].get("system"):
            return False  # include/wx/gtk/ is wxWidgets' GTK port, not the GTK toolkit's own headers
        dirs = getattr(self, "_dir_names", set())
        for header in _load_header_map()[pkg].get("headers", []):
            if header.endswith("/") and header.rstrip("/").split("/")[0].lower() in dirs:
                return True
        return False

    # ---- includes ---------------------------------------------------------------------------
    def _include_deps(self, root, source_files, all_files, result, add, submodules=()) -> None:
        seen: Dict[str, List[str]] = {}
        for rel in source_files:
            if _in_dependency(rel, list(submodules)):
                continue  # a dependency's own includes are not our dependencies
            text = _read_text(os.path.join(root, rel))
            if not text:
                continue
            clean = _strip_comments(text)
            for match in _INCLUDE_RE.finditer(clean):
                inc = match.group(2).strip().replace("\\", "/")
                line = clean.count("\n", 0, match.start()) + 1
                seen.setdefault(inc, []).append(f"{rel}:{line}")
        platform_hits: Dict[str, Dict[str, List[str]]] = {}
        for inc, where in seen.items():
            if inc.lower().endswith(_DATA_INCLUDE_SUFFIXES):
                continue
            pkg = package_for_header(inc)
            if is_system_header(inc) and not pkg:
                if ("/" in inc or "." in inc) and self._is_first_party(inc, all_files):
                    continue  # the repository's own types.h / stat.h shadows the system one
                family = platform_family(inc)
                if family:
                    platform_hits.setdefault(family, {})[inc] = where
                continue
            if self._is_first_party(inc, all_files):
                continue
            pkg_is_system = bool(pkg and _load_header_map()[pkg].get("system"))
            first = inc.lstrip("./").split("/")[0].lower()
            if "/" in inc.lstrip("./") and first in getattr(self, "_dir_names", ()) and first not in GENERIC_DIR_NAMES \
                    and not pkg_is_system:
                continue  # <libavutil/x.h> where libavutil/ is a directory of this repo (generated headers)
                # (not for OS libraries: a port directory named gtk/ or x11/ is not GTK's or X11's headers;
                #  not for include/ or src/: include/cef_app.h is CEF's, not this repository's)
            declared = getattr(self, "_configure_libs", {}).get(inc.lower())
            if declared and not pkg:
                name, constraint, where_declared = declared
                known = known_package(name)
                if known:
                    name = _load_header_map()[known]["conan"]
                purl = _conan_purl(name, None) if known else _generic_purl(name, None)
                add(
                    InferredDep(
                        name=name,
                        version=None,
                        purl=purl,
                        ecosystem="conan" if known else "generic",
                        confidence=CONFIDENCE_C,
                        source=SOURCE_INCLUDE,
                        evidence=[*where[:2], where_declared],
                        constraint=constraint,
                        kind="build-file",
                    )
                )
            elif pkg:
                meta = _load_header_map()[pkg]
                result_name = meta["conan"]
                add(
                    InferredDep(
                        name=result_name,
                        version=None,
                        purl=_conan_purl(result_name, None),
                        ecosystem="conan",
                        confidence=CONFIDENCE_C,
                        source=SOURCE_INCLUDE,
                        evidence=[*where[:3], declared[2]] if declared else where[:3],
                        constraint=declared[1] if declared else None,
                        kind="source-import",
                    )
                )
            else:
                result.unresolved_includes[inc] = len(where)
        if platform_enabled():
            for family, hits in platform_hits.items():
                dep = self._family_dep(family, hits, "includes")
                add(dep)

    @staticmethod
    def _is_first_party(inc: str, all_files: Dict[str, List[str]]) -> bool:
        # "../x/y.h" and "./y.h" are relative to the including file: drop the leading ./ and ../ parts.
        parts = [p for p in inc.split("/")]
        while parts and parts[0] in (".", ".."):
            parts.pop(0)
        inc = "/".join(parts)
        if not inc:
            return False
        candidates = all_files.get(parts[-1], [])
        return any(c == inc or c.endswith("/" + inc) for c in candidates)

    # ---- vendored trees ---------------------------------------------------------------------
    def _vendored_deps(self, root, source_files, submodules=()) -> List[InferredDep]:
        deps: List[InferredDep] = []
        submodules = list(submodules)
        for vendored in iter_vendored_dirs(root, submodules):
            child, path = vendored.name, vendored.path
            rel = _rel(root, path)
            if (vendored.language or rel in submodules or python_packages.claims(path, child)
                    or perl_packages.claims(path, child)):
                continue  # Python and Perl packages are read by their own inferrers
            wrapper = child.lower().endswith(WRAPPER_SUFFIXES)
            name = child[:-6] if wrapper else child
            dir_version = None
            named = _DIR_VERSION_RE.match(name)
            if named:
                name, dir_version = named.group("name"), named.group("version").replace("_", ".")
            # A "-cmake" wrapper is build glue: its own version is not the dependency's version.
            version = None if wrapper else sniff_vendored_version(path, name)
            if dir_version and not wrapper and (not version or _refines(dir_version, version)):
                version = dir_version
            pkg = known_package(name)
            evidence = [rel + "/"]
            if pkg:  # same identity the include scan uses, so both fold into one component
                conan = _load_header_map()[pkg]["conan"]
                deps.append(InferredDep(conan, version, _conan_purl(conan, version), "conan",
                                        CONFIDENCE_B if version else CONFIDENCE_C, SOURCE_VENDORED, evidence,
                                        kind="vendored"))
            else:
                deps.append(InferredDep(name, version, _generic_purl(name, version), "generic",
                                        CONFIDENCE_B if version else CONFIDENCE_C, SOURCE_VENDORED,
                                        evidence, kind="vendored"))
        return deps

    # ---- build files ------------------------------------------------------------------------
    def _build_file_deps(self, root: str, submodules=()) -> List[InferredDep]:
        deps: List[InferredDep] = []
        submodules = list(submodules)
        for dirpath, filenames in _walk(root):
            for fname in filenames:
                path = os.path.join(dirpath, fname)
                rel = _rel(root, path)
                if _in_dependency(rel, submodules):
                    continue  # a dependency's own build files describe its dependencies, not ours
                lower = fname.lower()
                if lower == "cmakelists.txt" or lower.endswith(".cmake"):
                    deps.extend(self._cmake(path, rel, root))
                elif lower == "vcpkg.json":
                    deps.extend(self._vcpkg(path, rel))
                elif lower == "module.bazel":
                    deps.extend(self._bazel_module(path, rel))
                elif _is_ci_or_docker(rel, lower):
                    deps.extend(self._ci_commands(path, rel))
                elif lower in ("workspace", "workspace.bazel"):
                    deps.extend(self._bazel_workspace(path, rel, root))
                elif lower == "meson.build":
                    deps.extend(self._meson_build(path, rel))
                elif lower in ("configure.ac", "configure.in"):
                    deps.extend(self._autotools(path, rel))
                elif lower.endswith(".wrap") and os.path.basename(dirpath) == "subprojects":
                    deps.extend(self._meson_wrap(path, rel))
        deps.extend(self._gitmodules(root))
        return deps

    @staticmethod
    def _tree_identity(directory: str) -> Optional[str]:
        """Header-map package named by the vendored tree's own build files (AC_INIT / project()), if any."""
        for fname, pattern in (("configure.ac", r"AC_INIT\(\s*\[?\s*([A-Za-z0-9_.+-]+)"),
                               ("CMakeLists.txt", r"\bproject\s*\(\s*([A-Za-z0-9_.+-]+)")):
            text = _read_text(os.path.join(directory, fname), 256_000)
            match = re.search(pattern, text, re.IGNORECASE) if text else None
            if match:
                return known_package(match.group(1))
        return None

    def _git_dep(self, name, url, ref, evidence, root_dir, kind, directory=None) -> InferredDep:
        """A git-sourced dependency; promoted to a registry purl only if its version can be resolved."""
        version = _tag_version(ref)
        if not version and directory and os.path.isdir(directory):
            version = sniff_vendored_version(directory, name)
        repo_name = re.sub(r"\.git$", "", (url or "").rstrip("/").rsplit("/", 1)[-1].rsplit(":", 1)[-1])
        pkg = (known_package(repo_name) if repo_name else None) or known_package(name)  # libjpeg-turbo, not jpeg
        tree_pkg = self._tree_identity(directory) if directory and os.path.isdir(directory) else None
        if tree_pkg and tree_pkg != pkg:
            pkg = tree_pkg  # a repository called libjpeg-turbo whose tree says AC_INIT([libjpeg]) *is* IJG libjpeg
        if pkg and version:
            conan = _load_header_map()[pkg]["conan"]
            return InferredDep(conan, version, _conan_purl(conan, version), "conan", CONFIDENCE_A if _tag_version(ref) else CONFIDENCE_B,
                               SOURCE_REGISTRY, evidence, repo_url=strip_url_credentials(url or "") or None, kind=kind)
        ref_version = version or (ref if ref and _SHA_RE.match(ref) else None)
        purl, clean_url = _git_purl(name, ref_version, url)
        if pkg:  # submodule "png" (libpng@<sha>) is the same component an #include <png.h> yields
            name = _load_header_map()[pkg]["conan"]
        return InferredDep(name, version or ref_version, purl, "github" if purl.startswith("pkg:github") else "generic",
                           CONFIDENCE_A if ref_version else CONFIDENCE_C, SOURCE_GIT, evidence, repo_url=clean_url, kind=kind)

    def _cmake(self, path: str, rel: str, root: str) -> List[InferredDep]:
        text = _read_text(path)
        if not text:
            return []
        text = re.sub(r"#[^\n]*", "", text)
        out: List[InferredDep] = []

        def line_of(pos: int) -> str:
            return f"{rel}:{text.count(chr(10), 0, pos) + 1}"

        for m in re.finditer(r"\bfind_package\s*\(\s*([A-Za-z0-9_+.-]+)([^)]*)\)", text, re.IGNORECASE):
            name, rest = m.group(1), m.group(2)
            ver = re.search(r"(?:^|\s)(\d+(?:\.\d+)+)(?=\s|$)", rest)
            exact = "EXACT" in rest.upper().split()
            dep = self._pkgconfig_dep(name, "=" if ver and exact else (">=" if ver else None),
                                      ver.group(1) if ver else None, line_of(m.start()))
            if dep:
                out.append(dep)

        for m in re.finditer(r"\bpkg_(?:check|search)_modules\s*\(\s*[A-Za-z0-9_]+((?:[^()]|\([^()]*\))*)\)", text, re.IGNORECASE):
            for name, op, ver in _pkgconfig_modules(m.group(1)):
                dep = self._pkgconfig_dep(name, op, ver, line_of(m.start()))
                if dep:
                    out.append(dep)

        for m in re.finditer(r"\b(FetchContent_Declare|ExternalProject_Add)\s*\(\s*([A-Za-z0-9_.+-]+)((?:[^()]|\([^()]*\))*)\)",
                             text, re.IGNORECASE):
            name, body = m.group(2), m.group(3)
            url = re.search(r"GIT_REPOSITORY\s+(\S+)", body)
            tag = re.search(r"GIT_TAG\s+(\S+)", body)
            if url:
                directory = None
                src = re.search(r"SOURCE_DIR\s+(\S+)", body)
                if src and "${" not in src.group(1):
                    directory = os.path.join(root, src.group(1))
                out.append(self._git_dep(name, url.group(1).strip('"'), tag.group(1).strip('"') if tag else None,
                                         [line_of(m.start())], root, "build-file", directory))
                continue
            archive = re.search(r"\bURL\s+(\S+)", body)
            if archive:
                ver = _VERSION_RE.search(archive.group(1).rsplit("/", 1)[-1])
                pkg = known_package(name)
                if pkg and ver:
                    conan = _load_header_map()[pkg]["conan"]
                    out.append(InferredDep(conan, ver.group(0), _conan_purl(conan, ver.group(0)), "conan", CONFIDENCE_A,
                                           SOURCE_REGISTRY, [line_of(m.start())], kind="build-file"))
                else:
                    out.append(InferredDep(name, ver.group(0) if ver else None, _generic_purl(name, ver.group(0) if ver else None,
                                           strip_url_credentials(archive.group(1))), "generic", CONFIDENCE_A if ver else CONFIDENCE_C,
                                           SOURCE_GIT, [line_of(m.start())], kind="build-file"))

        for m in re.finditer(r"\bCPMAddPackage\s*\(((?:[^()]|\([^()]*\))*)\)", text, re.IGNORECASE):
            body = m.group(1).strip()
            short = re.match(r'"?gh:([^/@"\s]+)/([^/@"\s]+)(?:@(\S+?))?"?$', body)
            if short:
                out.append(self._git_dep(short.group(2), f"https://github.com/{short.group(1)}/{short.group(2)}",
                                         short.group(3), [line_of(m.start())], root, "build-file"))
                continue
            name = re.search(r"\bNAME\s+(\S+)", body)
            gh = re.search(r"GITHUB_REPOSITORY\s+(\S+)", body)
            git = re.search(r"GIT_REPOSITORY\s+(\S+)", body)
            ref = re.search(r"\b(?:GIT_TAG|VERSION)\s+(\S+)", body)
            url = f"https://github.com/{gh.group(1)}" if gh else (git.group(1) if git else None)
            nm = name.group(1) if name else (url.rsplit("/", 1)[-1].removesuffix(".git") if url else None)
            if nm:
                out.append(self._git_dep(nm, url, ref.group(1) if ref else None, [line_of(m.start())], root, "build-file"))
        return out

    def _vcpkg(self, path: str, rel: str) -> List[InferredDep]:
        try:
            with open(path, "r", encoding="utf-8") as handle:
                data = json.load(handle)
        except (OSError, ValueError):
            return []
        if not isinstance(data, dict):
            return []
        overrides = {o.get("name"): o.get("version") for o in data.get("overrides", []) if isinstance(o, dict)}
        out: List[InferredDep] = []
        for entry in data.get("dependencies", []):
            name = entry if isinstance(entry, str) else (entry or {}).get("name")
            if not name:
                continue
            minimum = None if isinstance(entry, str) else entry.get("version>=")
            pkg = known_package(name)
            conan = _load_header_map()[pkg]["conan"] if pkg else name
            version = overrides.get(name)
            if version:
                out.append(InferredDep(conan, version, _conan_purl(conan, version) if pkg else _generic_purl(name, version),
                                       "conan" if pkg else "generic", CONFIDENCE_A, SOURCE_REGISTRY if pkg else SOURCE_GIT,
                                       [rel], kind="build-file"))
            else:
                out.append(InferredDep(conan, None, _conan_purl(conan, None) if pkg else _generic_purl(name, None),
                                       "conan" if pkg else "generic", CONFIDENCE_C, SOURCE_INCLUDE, [rel],
                                       constraint=f">={minimum}" if minimum else None, kind="build-file"))
        return out

    def _bazel_module(self, path: str, rel: str) -> List[InferredDep]:
        text = _read_text(path)
        if not text:
            return []
        out: List[InferredDep] = []
        for m in re.finditer(r"bazel_dep\s*\(([^)]*)\)", text):
            body = m.group(1)
            name = re.search(r'name\s*=\s*"([^"]+)"', body)
            version = re.search(r'version\s*=\s*"([^"]+)"', body)
            if not name or name.group(1).startswith("rules_") or name.group(1) in ("platforms", "bazel_skylib"):
                continue
            ver = version.group(1) if version else None
            pkg = known_package(name.group(1))
            line = f"{rel}:{text.count(chr(10), 0, m.start()) + 1}"
            if pkg and ver:
                conan = _load_header_map()[pkg]["conan"]
                out.append(InferredDep(conan, ver, _conan_purl(conan, ver), "conan", CONFIDENCE_A, SOURCE_REGISTRY, [line], kind="build-file"))
            else:
                out.append(InferredDep(name.group(1), ver, _generic_purl(name.group(1), ver), "generic",
                                       CONFIDENCE_A if ver else CONFIDENCE_C, SOURCE_GIT, [line], kind="build-file"))
        return out

    def _ci_commands(self, path: str, rel: str) -> List[InferredDep]:
        """Packages named by install commands in a Dockerfile or CI config.

        A distro/brew/vcpkg install names a package but no upstream version (distro versions are
        patched builds), so those are constraint-only; an explicit Conan reference resolves one.
        """
        text = _read_text(path)
        if not text:
            return []
        text = re.sub(r"\\\n", " ", text)  # join line continuations
        out: List[InferredDep] = []
        for m in _INSTALL_RE.finditer(text):
            tool, sub, rest = m.group(1), m.group(2), m.group(3)
            if sub not in _INSTALLERS[tool]:
                continue
            line = f"{rel}:{text.count(chr(10), 0, m.start(1)) + 1}"
            tokens = rest.split()
            skip_next = False
            for i, tok in enumerate(tokens):
                if skip_next:
                    skip_next = False
                    continue
                if tool == "conan":
                    ref = tok.split("=", 1)[1] if tok.startswith("--requires=") else (
                        tokens[i + 1] if tok == "--requires" and i + 1 < len(tokens) else (tok if not tok.startswith("-") else ""))
                    if tok == "--requires":
                        skip_next = True
                    found = _CONAN_REF_RE.match(ref.strip("\"'"))
                    if found:
                        out.append(InferredDep(found.group(1), found.group(2), _conan_purl(found.group(1), found.group(2)),
                                               "conan", CONFIDENCE_A, SOURCE_REGISTRY, [line], kind="ci-config"))
                    continue
                if tok.startswith("-"):
                    skip_next = tok in ("--virtual", "-t", "--target-release", "--triplet")
                    continue
                if tok in ("sudo", "\\") or "$" in tok or "/" in tok or tok.startswith((".", "@")):
                    continue
                name, version = _system_package_name(tok.split(":", 1)[0] if tool == "vcpkg" else tok)
                # A bare distro package ('curl', 'openssl') is usually the CLI tool; a library install
                # is named lib*/-dev/-devel. brew and vcpkg are library ecosystems.
                library_marked = name.startswith("lib") or name.endswith(("-dev", "-devel", "-static"))
                if tool in ("apt-get", "apt", "apk", "yum", "dnf") and not library_marked:
                    continue
                if tool == "brew" and name in _CLI_ONLY_BREW:
                    continue
                pkg = _known_from_package_name(name)
                if not pkg:
                    continue
                conan = _load_header_map()[pkg]["conan"]
                out.append(InferredDep(conan, None, _conan_purl(conan, None), "conan", CONFIDENCE_C, SOURCE_INCLUDE, [line],
                                       constraint=f"{tool}={version}" if version else None, kind="ci-config"))
        return out

    def _bazel_workspace(self, path: str, rel: str, root: str) -> List[InferredDep]:
        text = _read_text(path)
        if not text:
            return []
        text = re.sub(r"#[^\n]*", "", text)
        out: List[InferredDep] = []
        call = r"\b(http_archive|new_git_repository|git_repository)\s*\(((?:[^()]|\([^()]*\))*)\)"
        for m in re.finditer(call, text):
            kind, body = m.group(1), m.group(2)
            name = re.search(r'\bname\s*=\s*"([^"]+)"', body)
            if not name:
                continue
            line = f"{rel}:{text.count(chr(10), 0, m.start()) + 1}"
            if kind == "http_archive":
                url = re.search(r'"(https?://[^"]+)"', body)
                prefix = re.search(r'strip_prefix\s*=\s*"([^"]+)"', body)
                ver = None
                for hint in ((prefix.group(1) if prefix else ""), (url.group(1).rsplit("/", 1)[-1] if url else "")):
                    found = _VERSION_RE.search(hint)
                    if found:
                        ver = found.group(0)
                        break
                pkg = known_package(name.group(1))
                if pkg and ver:
                    conan = _load_header_map()[pkg]["conan"]
                    out.append(InferredDep(conan, ver, _conan_purl(conan, ver), "conan", CONFIDENCE_A,
                                           SOURCE_REGISTRY, [line], kind="build-file"))
                else:
                    out.append(InferredDep(name.group(1), ver, _generic_purl(name.group(1), ver,
                                           strip_url_credentials(url.group(1)) if url else None), "generic",
                                           CONFIDENCE_A if ver else CONFIDENCE_C, SOURCE_GIT, [line],
                                           repo_url=strip_url_credentials(url.group(1)) if url else None,
                                           kind="build-file"))
            else:
                remote = re.search(r'remote\s*=\s*"([^"]+)"', body)
                ref = re.search(r'\b(?:tag|commit)\s*=\s*"([^"]+)"', body)
                out.append(self._git_dep(name.group(1), remote.group(1) if remote else None,
                                         ref.group(1) if ref else None, [line], root, "build-file"))
        return out

    def _meson_build(self, path: str, rel: str) -> List[InferredDep]:
        text = _read_text(path)
        if not text:
            return []
        out: List[InferredDep] = []
        for m in re.finditer(r"\bdependency\s*\(\s*'([^']+)'([^)]*)\)", text):
            pkg = known_package(m.group(1))
            if not pkg:
                continue
            constraint = re.search(r"version\s*:\s*'([^']+)'", m.group(2))
            conan = _load_header_map()[pkg]["conan"]
            out.append(InferredDep(conan, None, _conan_purl(conan, None), "conan", CONFIDENCE_C, SOURCE_INCLUDE,
                                   [f"{rel}:{text.count(chr(10), 0, m.start()) + 1}"],
                                   constraint=constraint.group(1) if constraint else None, kind="build-file"))
        return out

    def _self_names_for(self, root: str) -> Set[str]:
        """Names that refer to the scanned project itself (repo directory, CMake project()), never a dependency."""
        names = {normalize_dep_name(os.path.basename(root))}
        for fname in ("CMakeLists.txt",):
            text = _read_text(os.path.join(root, fname), 256_000)
            for m in re.finditer(r"\bproject\s*\(\s*([A-Za-z0-9_.+-]+)", text or "", re.IGNORECASE):
                names.add(normalize_dep_name(m.group(1)))
        return names

    def _language_standard(self, family: str) -> Optional[str]:
        """'C++17' / 'C11' from the root CMakeLists.txt or meson.build, as the version constraint of a language
        runtime family (the toolchain itself is not versioned in the source tree)."""
        root = getattr(self, "_root", None)
        if not root or family not in ("cpp-standard-library", "c-standard-library"):
            return None
        cxx = family == "cpp-standard-library"
        for fname, patterns in (
            ("CMakeLists.txt", (r"CMAKE_%s_STANDARD\s+(\d+)" % ("CXX" if cxx else "C"), r"cxx_std_(\d+)" if cxx else r"c_std_(\d+)")),
            ("meson.build", (r"%s_std\s*=\s*'?(?:gnu|c)\+\+(\d+)" % "cpp" if cxx else r"\bc_std\s*=\s*'?(?:gnu|c)(\d+)",)),
        ):
            text = _read_text(os.path.join(root, fname), 256_000)
            for pattern in patterns if text else ():
                match = re.search(pattern, text)
                if match:
                    return ("C++" if cxx else "C") + match.group(1)
        return None

    def _family_dep(self, family: str, items: Dict[str, List[str]], label: str) -> InferredDep:
        category, description = PLATFORM_FAMILIES[family]
        names = sorted(items)
        shown = ", ".join(names[:8]) + (f" (+{len(names) - 8} more)" if len(names) > 8 else "")
        evidence = [f"{label}: {shown}"]
        for name in names:
            first = items[name][:1]
            if first and first[0] not in evidence:
                evidence.append(first[0])
            if len(evidence) >= 3:
                break
        return InferredDep(family, None, _generic_purl(family, None), "generic", CONFIDENCE_C, SOURCE_INCLUDE, evidence,
                           constraint=self._language_standard(family), kind="platform", category=category,
                           description=description)

    def _platform_dep(self, name: str, where: str) -> Optional[InferredDep]:
        """A build-file entry that is a platform facility or a build tool rather than a library."""
        hit = platform_library(name)
        if hit is None or not platform_enabled():
            return None
        kind, value = hit
        if kind == "family":
            return self._family_dep(value, {name: [where]}, "links")
        category = "build-tool" if kind == "tool" else "system-library"
        return InferredDep(value, None, _generic_purl(value, None), "generic", CONFIDENCE_C, SOURCE_INCLUDE, [where],
                           kind="platform", category=category,
                           description="Build-time tool required by the build files" if kind == "tool" else None)

    def _pkgconfig_dep(self, name: str, op: Optional[str], version: Optional[str], where: str) -> Optional[InferredDep]:
        """A library named by pkg-config / find_package. Known packages use the header map identity; unknown ones
        are still real dependencies (that is what the build asks the system for), so they are listed versionless."""
        pkg = known_package(name)
        if pkg:
            conan = _load_header_map()[pkg]["conan"]
            if op == "=" and version:
                return InferredDep(conan, version, _conan_purl(conan, version), "conan", CONFIDENCE_A,
                                   SOURCE_REGISTRY, [where], kind="build-file")
            return InferredDep(conan, None, _conan_purl(conan, None), "conan", CONFIDENCE_C, SOURCE_INCLUDE, [where],
                               constraint=f"{op}{version}" if op and version else None, kind="build-file")
        platform = self._platform_dep(name, where)
        if platform:
            return platform
        clean = _clean_library_name(name)
        key = normalize_dep_name(clean)
        if (len(key) < 2 or key in _BUILD_TOOL_PACKAGES or key in _CONFIGURE_NOISE
                or key in getattr(self, "_self_names", set())):
            return None
        return InferredDep(clean, None, _generic_purl(clean, None), "generic", CONFIDENCE_C, SOURCE_INCLUDE, [where],
                           constraint=f"{op}{version}" if op and version else None, kind="build-file")

    def _autotools(self, path: str, rel: str) -> List[InferredDep]:
        text = _read_text(path)
        if not text:
            return []
        out: List[InferredDep] = []
        for m in re.finditer(r"PKG_CHECK_MODULES\(", text):
            body = _balanced(text, m.end() - 1)
            args = _split_top_level(body)
            if len(args) < 2:
                continue
            line = f"{rel}:{text.count(chr(10), 0, m.start()) + 1}"
            for name, op, ver in _pkgconfig_modules(args[1]):
                dep = self._pkgconfig_dep(name, op, ver, line)
                if dep:
                    out.append(dep)
        # AC_CHECK_LIB([jbig], [jbg_dec_init], ...) / AC_SEARCH_LIBS(func, [lib1 lib2]): libraries the build links when found
        libs: List[Tuple[str, int]] = []
        for m in re.finditer(r"\bAC_CHECK_LIB\(\s*\[?\s*([^\],)\s]+)", text):
            libs.append((m.group(1), m.start()))
        for m in re.finditer(r"\bAC_SEARCH_LIBS\(\s*\[?[^,\]]*\]?\s*,\s*\[?([^\],)]+)", text):
            libs.extend((lib, m.start()) for lib in m.group(1).split())
        for lib, pos in libs:
            lib = lib[2:] if lib.startswith("-l") else lib
            if not lib or "$" in lib or "@" in lib:
                continue
            dep = self._pkgconfig_dep(lib, None, None, f"{rel}:{text.count(chr(10), 0, pos) + 1}")
            if dep:
                out.append(dep)
        return out

    # Hand-written ./configure scripts (FFmpeg and friends) declare their external libraries with helper
    # functions: require_pkg_config <feature> "<pkg> >= 1.2" "hdr.h ..." <func>, require <feature> hdr.h func -lfoo.
    _CONFIGURE_PKG_RE = re.compile(
        r'\b(?:require|check)_pkg_config(?:_cpp|_cxx|_header_only)?\s+([A-Za-z0-9_]+)\s+("[^"\n]*"|[^\s"]+)\s+("[^"\n]*"|[^\s"]+)'
    )
    _CONFIGURE_LIB_RE = re.compile(r'\b(?:require|check_lib)(?:_cpp|_cxx)?\s+([A-Za-z0-9_]+)\s+("[^"\n]*"|[^\s"]+)([^\n]*)')

    def _custom_configure(self, root: str) -> Dict[str, Tuple[str, Optional[str], str]]:
        """header (lower) -> (library name, version constraint, 'configure:LINE') from a ./configure script."""
        found: Dict[str, Tuple[str, Optional[str], str]] = {}
        for fname in ("configure", "configure.sh"):
            path = os.path.join(root, fname)
            text = _read_text(path, 2_000_000) if os.path.isfile(path) else None
            if not text or "generated by gnu autoconf" in text[:2000].lower():
                continue  # missing, or a generated autoconf script (configure.ac is handled elsewhere)
            rel = fname
            for match in self._CONFIGURE_PKG_RE.finditer(text):
                spec = match.group(2).strip('"').split()
                feature, headers = match.group(1), match.group(3).strip('"')
                if not spec or "$" in spec[0]:
                    continue
                name = spec[0]
                constraint = None
                if len(spec) >= 3 and spec[1] in (">=", ">", "="):
                    constraint = f"{spec[1]}{spec[2]}"
                self._remember_configure(found, name, constraint, headers, f"{rel}:{text.count(chr(10), 0, match.start()) + 1}", feature)
            for match in self._CONFIGURE_LIB_RE.finditer(text):
                feature, headers, rest = match.group(1), match.group(2).strip('"'), match.group(3)
                link = re.search(r"-l([A-Za-z0-9_.+-]+)", rest)
                name = link.group(1) if link else re.sub(r"^lib", "", feature)
                if "$" in name:
                    continue
                self._remember_configure(found, name, None, headers, f"{rel}:{text.count(chr(10), 0, match.start()) + 1}", feature)
        return found

    @staticmethod
    def _remember_configure(found, name, constraint, headers, where, feature) -> None:
        name = re.sub(r"(?:[-_]\d+(?:\.\d+)*|_threads)$", "", name)  # lilv-0, librsvg-2.0, libjxl_threads
        name = re.sub(r"^(libva)-(?:drm|x11|win32|wayland|glx)$", r"\1", name)  # one library, several pkg-config modules
        if not name or name.lower() in _CONFIGURE_NOISE or feature.lower() in _CONFIGURE_NOISE:
            return
        for header in headers.split():
            header = header.strip("<>\"'")
            if "$" in header or not header.lower().endswith((".h", ".hpp", ".hh")):
                continue  # FT_FREETYPE_H style macros, shell variables
            found.setdefault(header.lower(), (name, constraint, where))

    def _meson_wrap(self, path: str, rel: str) -> List[InferredDep]:
        text = _read_text(path, 64_000)
        if not text:
            return []
        name = os.path.splitext(os.path.basename(path))[0]
        directory = re.search(r"^directory\s*=\s*(\S+)", text, re.MULTILINE)
        url = re.search(r"^(?:source_url|url)\s*=\s*(\S+)", text, re.MULTILINE)
        revision = re.search(r"^revision\s*=\s*(\S+)", text, re.MULTILINE)
        version = None
        if directory:
            m = _VERSION_RE.search(directory.group(1))
            version = m.group(0) if m else None
        if not version and revision:
            version = _tag_version(revision.group(1))
        pkg = known_package(name)
        if pkg and version:
            conan = _load_header_map()[pkg]["conan"]
            return [InferredDep(conan, version, _conan_purl(conan, version), "conan", CONFIDENCE_A, SOURCE_REGISTRY, [rel], kind="build-file")]
        return [InferredDep(name, version, _generic_purl(name, version, strip_url_credentials(url.group(1)) if url else None),
                            "generic", CONFIDENCE_A if version else CONFIDENCE_C, SOURCE_GIT, [rel],
                            repo_url=strip_url_credentials(url.group(1)) if url else None, kind="build-file")]

    def _gitmodules(self, root: str) -> List[InferredDep]:
        path = os.path.join(root, ".gitmodules")
        text = _read_text(path, 128_000)
        if not text:
            return []
        out: List[InferredDep] = []
        for block in re.finditer(r'\[submodule\s+"([^"]+)"\]((?:\n[ \t]+[^\n]*)+)', text):
            body = block.group(2)
            sub_path = re.search(r"path\s*=\s*(\S+)", body)
            url = re.search(r"url\s*=\s*(\S+)", body)
            if not sub_path:
                continue
            name = os.path.basename(sub_path.group(1).rstrip("/"))
            sha = self._gitlink_sha(root, sub_path.group(1))
            directory = os.path.join(root, sub_path.group(1))
            out.append(self._git_dep(name, url.group(1) if url else None, sha, [".gitmodules"], root, "submodule", directory))
        return out

    @staticmethod
    def _gitlink_sha(root: str, sub_path: str) -> Optional[str]:
        try:
            done = subprocess.run(["git", "-C", root, "ls-tree", "HEAD", "--", sub_path],
                                  capture_output=True, text=True, timeout=10, check=False)
        except (OSError, subprocess.SubprocessError):
            return None
        match = re.match(r"160000 commit ([0-9a-f]{40})\t", done.stdout or "")
        return match.group(1) if match else None
