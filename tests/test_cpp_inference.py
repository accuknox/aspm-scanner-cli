import json
import os
import tempfile
import unittest

from aspm_cli.inference import infer_dependencies
from aspm_cli.inference.base import normalize_dep_name, strip_url_credentials
from aspm_cli.inference.cpp import (
    CppInferrer,
    _load_header_map,
    is_system_header,
    package_for_header,
    sniff_vendored_version,
)
from aspm_cli.inference.overlay import inferred_overlay, render_conan_lock


def write(root, rel, text=""):
    path = os.path.join(root, rel)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(text)


def by_name(result):
    return {d.name: d for d in result.deps}


class TestHeaderMap(unittest.TestCase):
    def test_no_header_claimed_by_two_packages(self):
        seen = {}
        for pkg, meta in _load_header_map().items():
            for header in meta["headers"]:
                self.assertNotIn(header, seen, f"{header} in {pkg} and {seen.get(header)}")
                seen[header] = pkg

    def test_every_package_has_conan_name(self):
        for pkg, meta in _load_header_map().items():
            self.assertTrue(meta.get("conan"), pkg)

    def test_lookup(self):
        self.assertEqual(package_for_header("openssl/ssl.h"), "openssl")
        self.assertEqual(package_for_header("zlib.h"), "zlib")
        self.assertIsNone(package_for_header("myproject/zlib.h"))

    def test_system_headers(self):
        for header in ("stdio.h", "vector", "sys/socket.h", "unistd.h", "bits/stdc++.h", "windows.h"):
            self.assertTrue(is_system_header(header), header)
        self.assertFalse(is_system_header("openssl/ssl.h"))
        self.assertFalse(is_system_header("zlib.h"))


class TestIncludeInference(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = self.tmp.name

    def tearDown(self):
        self.tmp.cleanup()

    def test_system_and_first_party_includes_are_not_dependencies(self):
        write(self.root, "src/main.cpp", '#include <stdio.h>\n#include <vector>\n#include "util/helper.h"\n#include <sys/types.h>\n')
        write(self.root, "src/util/helper.h", "")
        result = CppInferrer().infer(self.root)
        # std / POSIX headers are never *third-party* packages: they only surface as platform-family components
        self.assertEqual({d.kind for d in result.deps}, {"platform"})
        self.assertEqual({d.name for d in result.deps}, {"c-standard-library", "cpp-standard-library", "posix-libc"})
        self.assertNotIn("helper", {normalize_dep_name(d.name) for d in result.deps})

    def test_known_include_becomes_versionless_flagged_component(self):
        write(self.root, "a.cpp", '#include <openssl/ssl.h>\n#include <zlib.h>\n')
        deps = by_name(CppInferrer().infer(self.root))
        self.assertEqual(set(deps), {"openssl", "zlib"})
        dep = deps["openssl"]
        self.assertIsNone(dep.version)
        self.assertEqual(dep.confidence, "C")
        self.assertFalse(dep.lookup_eligible)
        comp = dep.to_component()
        self.assertNotIn("version", comp)
        props = {p["name"]: p["value"] for p in comp["properties"]}
        self.assertEqual(props["accuknox:inferred"], "source-import")
        self.assertEqual(props["accuknox:confidence"], "C")
        self.assertTrue(props["accuknox:evidence"].startswith("a.cpp:1"))

    def test_commented_out_includes_are_ignored(self):
        write(self.root, "a.cpp", '// #include <zlib.h>\n/* #include <openssl/ssl.h> */\n#if 0\n#include <curl/curl.h>\n#endif\n')
        self.assertEqual(CppInferrer().infer(self.root).deps, [])

    def test_unknown_external_include_is_counted_not_emitted(self):
        write(self.root, "a.cpp", '#include <acme/secret.h>\n')
        result = CppInferrer().infer(self.root)
        self.assertEqual(result.deps, [])
        self.assertEqual(result.unresolved_includes, {"acme/secret.h": 1})

    def test_existing_names_are_skipped(self):
        write(self.root, "a.cpp", '#include <zlib.h>\n#include <openssl/ssl.h>\n')
        result = CppInferrer().infer(self.root, existing_names={"ZLIB"})
        self.assertEqual(set(by_name(result)), {"openssl"})


class TestBuildFileEvidence(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = self.tmp.name

    def tearDown(self):
        self.tmp.cleanup()

    def test_find_package_version_is_a_constraint_not_a_version(self):
        write(self.root, "CMakeLists.txt", "find_package(Boost 1.70 REQUIRED)\nfind_package(ZLIB EXACT 1.2.11)\n")
        deps = by_name(CppInferrer().infer(self.root))
        self.assertIsNone(deps["boost"].version)
        self.assertEqual(deps["boost"].constraint, ">=1.70")
        self.assertFalse(deps["boost"].lookup_eligible)
        self.assertEqual(deps["zlib"].version, "1.2.11")
        self.assertTrue(deps["zlib"].lookup_eligible)

    def test_fetchcontent_known_package_with_release_tag_is_registry_purl(self):
        write(self.root, "CMakeLists.txt",
              "FetchContent_Declare(fmt\n  GIT_REPOSITORY https://github.com/fmtlib/fmt.git\n  GIT_TAG 9.1.0)\n")
        dep = by_name(CppInferrer().infer(self.root))["fmt"]
        self.assertEqual(dep.purl, "pkg:conan/fmt@9.1.0")
        self.assertTrue(dep.lookup_eligible)
        self.assertEqual(dep.confidence, "A")

    def test_fetchcontent_private_git_dep_is_listed_without_lookup_and_without_credentials(self):
        write(self.root, "CMakeLists.txt",
              "FetchContent_Declare(acme_core\n  GIT_REPOSITORY https://user:tok3n@git.acme.corp/platform/core.git\n  GIT_TAG main)\n")
        dep = by_name(CppInferrer().infer(self.root))["acme_core"]
        self.assertFalse(dep.lookup_eligible)
        self.assertEqual(dep.source, "git")
        self.assertNotIn("tok3n", json.dumps(dep.to_component()))
        self.assertNotIn("tok3n", dep.purl)

    def test_github_private_dep_gets_github_purl_at_sha(self):
        sha = "a" * 40
        write(self.root, "CMakeLists.txt",
              f"FetchContent_Declare(core\n  GIT_REPOSITORY git@github.com:Acme/Core.git\n  GIT_TAG {sha})\n")
        dep = by_name(CppInferrer().infer(self.root))["core"]
        self.assertEqual(dep.purl, f"pkg:github/acme/core@{sha}")
        self.assertFalse(dep.lookup_eligible)

    def test_cpm_shorthand(self):
        write(self.root, "CMakeLists.txt", 'CPMAddPackage("gh:gabime/spdlog@1.11.0")\n')
        dep = by_name(CppInferrer().infer(self.root))["spdlog"]
        self.assertEqual(dep.version, "1.11.0")

    def test_vcpkg_overrides_resolve_versions(self):
        write(self.root, "vcpkg.json", json.dumps({
            "dependencies": ["zlib", {"name": "openssl", "version>=": "1.1.1"}],
            "overrides": [{"name": "zlib", "version": "1.2.11"}],
        }))
        deps = by_name(CppInferrer().infer(self.root))
        self.assertEqual(deps["zlib"].version, "1.2.11")
        self.assertIsNone(deps["openssl"].version)
        self.assertEqual(deps["openssl"].constraint, ">=1.1.1")

    def test_bazel_module(self):
        write(self.root, "MODULE.bazel", 'bazel_dep(name = "zlib", version = "1.3")\nbazel_dep(name = "rules_cc", version = "0.0.9")\n')
        deps = by_name(CppInferrer().infer(self.root))
        self.assertEqual(deps["zlib"].version, "1.3")
        self.assertNotIn("rules_cc", deps)

    def test_meson_wrap(self):
        write(self.root, "subprojects/zlib.wrap", "[wrap-file]\ndirectory = zlib-1.2.11\nsource_url = https://zlib.net/zlib-1.2.11.tar.gz\n")
        self.assertEqual(by_name(CppInferrer().infer(self.root))["zlib"].version, "1.2.11")


class TestVendoredAndSubmodules(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = self.tmp.name

    def tearDown(self):
        self.tmp.cleanup()

    def test_vendored_known_package_version_from_header_macro(self):
        write(self.root, "third_party/zlib/zlib.h", '#define ZLIB_VERSION "1.2.11"\n')
        write(self.root, "src/a.cpp", '#include <zlib.h>\n')
        deps = by_name(CppInferrer().infer(self.root))
        self.assertEqual(deps["zlib"].version, "1.2.11")
        self.assertEqual(deps["zlib"].confidence, "B")
        self.assertEqual(deps["zlib"].source, "vendored")
        self.assertTrue(deps["zlib"].lookup_eligible)

    def test_vendored_unknown_dir_is_listed_without_lookup(self):
        write(self.root, "third_party/acme_codec/VERSION", "2.4.1\n")
        write(self.root, "third_party/acme_codec/codec.h", "")
        deps = by_name(CppInferrer().infer(self.root))
        self.assertEqual(deps["acme_codec"].version, "2.4.1")
        self.assertFalse(deps["acme_codec"].lookup_eligible)

    def test_vendored_versionless_dir_is_c(self):
        write(self.root, "vendor/mystery/m.c", "")
        dep = by_name(CppInferrer().infer(self.root))["mystery"]
        self.assertIsNone(dep.version)
        self.assertEqual(dep.confidence, "C")

    def test_includes_inside_vendored_trees_are_not_ours(self):
        write(self.root, "third_party/foo/foo.c", '#include <openssl/ssl.h>\n')
        self.assertNotIn("openssl", by_name(CppInferrer().infer(self.root)))

    def test_gitmodules_private_submodule(self):
        write(self.root, ".gitmodules",
              '[submodule "libs/core"]\n\tpath = libs/core\n\turl = https://token@git.acme.corp/x/core.git\n')
        dep = by_name(CppInferrer().infer(self.root))["core"]
        self.assertEqual(dep.source, "git")
        self.assertFalse(dep.lookup_eligible)
        self.assertEqual(dep.kind, "submodule")
        self.assertNotIn("token@", json.dumps(dep.to_component()))

    def test_sniff_project_version_in_cmake(self):
        write(self.root, "lib/CMakeLists.txt", "project(lib VERSION 3.2.1 LANGUAGES C)\n")
        self.assertEqual(sniff_vendored_version(os.path.join(self.root, "lib"), "lib"), "3.2.1")


class TestOverlayAndSafety(unittest.TestCase):
    def test_overlay_contains_only_resolved_registry_deps_and_is_removed(self):
        with tempfile.TemporaryDirectory() as root:
            write(root, "CMakeLists.txt", "find_package(ZLIB EXACT 1.2.11)\nfind_package(OpenSSL 1.1)\n")
            deps = CppInferrer().infer(root).deps
            before = sorted(os.listdir(root))
            with inferred_overlay(deps) as overlay:
                self.assertTrue(overlay and not overlay.startswith(root))
                lock = json.load(open(os.path.join(overlay, "conan.lock")))
                self.assertEqual(lock["requires"], ["zlib/1.2.11"])
            self.assertFalse(os.path.exists(overlay))
            self.assertEqual(sorted(os.listdir(root)), before)

    def test_overlay_is_none_without_eligible_deps(self):
        with inferred_overlay([]) as overlay:
            self.assertIsNone(overlay)

    def test_inference_never_writes_into_tree(self):
        with tempfile.TemporaryDirectory() as root:
            write(root, "a.cpp", "#include <zlib.h>\n")
            snapshot = sorted(os.listdir(root))
            infer_dependencies(root)
            self.assertEqual(sorted(os.listdir(root)), snapshot)

    def test_helpers(self):
        self.assertEqual(strip_url_credentials("https://u:p@h.com/x.git"), "https://h.com/x.git")
        self.assertEqual(normalize_dep_name("acme/Boost"), "boost")
        self.assertEqual(normalize_dep_name("nlohmann_json"), normalize_dep_name("nlohmann-json"))
        self.assertIn("zlib/1.2.11", render_conan_lock(CppInferrer().infer(self._zlib_tree()).deps))

    def _zlib_tree(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        write(self._tmp.name, "CMakeLists.txt", "find_package(ZLIB EXACT 1.2.11)\n")
        return self._tmp.name


if __name__ == "__main__":
    unittest.main()


class TestVendoredHeaderNames(unittest.TestCase):
    def test_openssl_style_version_header(self):
        with tempfile.TemporaryDirectory() as root:
            write(root, "third_party/openssl/include/openssl/opensslv.h",
                  '# define OPENSSL_VERSION_NUMBER 0x1010111fL\n# define OPENSSL_VERSION_TEXT "OpenSSL 1.1.1k  25 Mar 2021"\n')
            dep = by_name(CppInferrer().infer(root))["openssl"]
            self.assertEqual(dep.version, "1.1.1k")
            self.assertEqual(dep.purl, "pkg:conan/openssl@1.1.1k")


class TestMoreBuildSystems(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = self.tmp.name

    def tearDown(self):
        self.tmp.cleanup()

    def test_bazel_workspace_http_archive_and_git_repository(self):
        write(self.root, "WORKSPACE", '''
http_archive(
    name = "zlib",
    urls = ["https://zlib.net/zlib-1.2.11.tar.gz"],
    strip_prefix = "zlib-1.2.11",
)
http_archive(name = "acme_codec", urls = ["https://user:pw@git.acme.corp/codec-3.1.0.tar.gz"])
git_repository(name = "acme_core", remote = "https://git.acme.corp/core.git", commit = "%s")
''' % ("b" * 40))
        deps = by_name(CppInferrer().infer(self.root))
        self.assertEqual(deps["zlib"].purl, "pkg:conan/zlib@1.2.11")
        self.assertTrue(deps["zlib"].lookup_eligible)
        self.assertEqual(deps["acme_codec"].version, "3.1.0")
        self.assertFalse(deps["acme_codec"].lookup_eligible)
        self.assertNotIn("pw@", json.dumps(deps["acme_codec"].to_component()))
        self.assertFalse(deps["acme_core"].lookup_eligible)
        self.assertEqual(deps["acme_core"].version, "b" * 40)

    def test_meson_dependency_is_constraint_only_and_ignores_unknown(self):
        write(self.root, "meson.build", "zlib = dependency('zlib', version: '>=1.2')\nx = dependency('totally-unknown')\n")
        deps = by_name(CppInferrer().infer(self.root))
        self.assertEqual(set(deps), {"zlib"})
        self.assertIsNone(deps["zlib"].version)
        self.assertEqual(deps["zlib"].constraint, ">=1.2")

    def test_autotools_exact_resolves_range_does_not(self):
        write(self.root, "configure.ac", "PKG_CHECK_MODULES([ZLIB], [zlib = 1.2.11])\nPKG_CHECK_MODULES([SSL], [openssl >= 1.1.0])\n")
        deps = by_name(CppInferrer().infer(self.root))
        self.assertEqual(deps["zlib"].version, "1.2.11")
        self.assertIsNone(deps["openssl"].version)
        self.assertEqual(deps["openssl"].constraint, ">=1.1.0")


class TestRealRepoRegressions(unittest.TestCase):
    """Found by scanning nothings/stb and mackron/miniaudio."""

    def test_relative_includes_are_first_party(self):
        with tempfile.TemporaryDirectory() as root:
            write(root, "miniaudio.c", "")
            write(root, "examples/a.c", '#include "../miniaudio.c"\n#include "./b.h"\n')
            write(root, "examples/b.h", "")
            result = CppInferrer().infer(root)
            self.assertEqual(result.deps, [])
            self.assertEqual(result.unresolved_includes, {})

    def test_header_matching_is_case_insensitive_and_supports_prefix_globs(self):
        self.assertEqual(package_for_header("sdl.h"), "sdl")
        self.assertEqual(package_for_header("SDL_opengl.h"), "sdl")
        self.assertEqual(package_for_header("SDL/SDL.h"), "sdl")
        self.assertEqual(package_for_header("vorbis/vorbisfile.h"), "libvorbis")

    def test_platform_headers_are_not_dependencies(self):
        for header in ("emscripten.h", "jni.h", "dos.h", "intrin.h", "gl/gl.h", "GL/glu.h", "alsa/asoundlib.h"):
            self.assertTrue(is_system_header(header), header)

    def test_header_map_prefix_globs_do_not_collide(self):
        from aspm_cli.inference.cpp import _header_index
        _exact, prefixes = _header_index()
        keys = [k for k, _ in prefixes]
        self.assertEqual(len(keys), len(set(keys)))


class TestDockerfileAndCiEvidence(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = self.tmp.name

    def tearDown(self):
        self.tmp.cleanup()

    def test_dockerfile_apt_install_is_constraint_only(self):
        write(self.root, "Dockerfile", "FROM ubuntu:22.04\nRUN apt-get update && \\\n    apt-get install -y --no-install-recommends \\\n"
                                      "    build-essential cmake libssl-dev=3.0.2-0ubuntu1.15 libboost-all-dev zlib1g-dev:amd64 ninja-build\n")
        deps = by_name(CppInferrer().infer(self.root))
        self.assertEqual(set(deps), {"openssl", "boost", "zlib"})
        for dep in deps.values():
            self.assertIsNone(dep.version)  # a distro version is a patched build, not an upstream version
            self.assertFalse(dep.lookup_eligible)
            self.assertEqual(dep.kind, "ci-config")
        self.assertEqual(deps["openssl"].constraint, "apt-get=3.0.2-0ubuntu1.15")
        self.assertTrue(deps["openssl"].evidence[0].startswith("Dockerfile:"))

    def test_github_workflow_conan_ref_resolves_version(self):
        write(self.root, ".github/workflows/ci.yml",
              "jobs:\n  b:\n    steps:\n      - run: conan install zlib/1.2.11@ --build=missing\n"
              "      - run: conan install --requires=fmt/9.1.0 --build=missing\n"
              "      - run: sudo apt install libcurl4-openssl-dev\n      - run: brew install sdl2\n"
              "      - run: vcpkg install openssl:x64-linux\n")
        deps = by_name(CppInferrer().infer(self.root))
        self.assertEqual(deps["zlib"].version, "1.2.11")
        self.assertTrue(deps["zlib"].lookup_eligible)
        self.assertEqual(deps["fmt"].version, "9.1.0")
        self.assertEqual({"libcurl", "sdl", "openssl"} - set(deps), set())
        self.assertFalse(deps["libcurl"].lookup_eligible)

    def test_unrelated_install_lines_are_ignored(self):
        write(self.root, "Dockerfile", "RUN apt-get install -y curl git openssl ca-certificates python3-pip\nRUN pip install conan\n")
        write(self.root, ".github/workflows/x.yml", "steps:\n  - run: brew install curl openssl@3\n")
        self.assertEqual(set(by_name(CppInferrer().infer(self.root))), {"openssl"})  # only brew's openssl@3


class TestLargeRepoRegressions(unittest.TestCase):
    """Found by scanning ClickHouse and dolphin."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = self.tmp.name

    def tearDown(self):
        self.tmp.cleanup()

    def test_cmake_wrapper_is_folded_into_its_submodule_without_its_own_version(self):
        write(self.root, ".gitmodules", '[submodule "contrib/zlib-ng"]\n\tpath = contrib/zlib-ng\n\turl = https://github.com/zlib-ng/zlib-ng\n')
        write(self.root, "contrib/zlib-ng-cmake/CMakeLists.txt", "project(glue VERSION 200.0.0)\n")
        os.makedirs(os.path.join(self.root, "contrib/zlib-ng"))
        deps = CppInferrer().infer(self.root).deps
        self.assertEqual([d.name for d in deps], ["zlib-ng"])
        self.assertEqual(deps[0].kind, "submodule")
        self.assertIn("contrib/zlib-ng-cmake/", deps[0].evidence)

    def test_cmake_wrapper_without_submodule_keeps_no_version(self):
        write(self.root, "contrib/foo-cmake/CMakeLists.txt", "project(glue VERSION 9.9.9)\n")
        dep = by_name(CppInferrer().infer(self.root))["foo"]
        self.assertIsNone(dep.version)

    def test_generic_and_nested_directories_are_not_dependencies(self):
        write(self.root, "Externals/discord-rpc/thirdparty/include/rapidjson/a.h", "")
        write(self.root, "Externals/mbedtls/3rdparty/everest/x.c", "")
        write(self.root, "Externals/mbedtls/CMakeLists.txt", "find_package(ZLIB)\n")
        names = set(by_name(CppInferrer().infer(self.root)))
        self.assertEqual(names, {"discord-rpc", "mbedtls"})  # not include / everest / zlib

    def test_build_files_and_includes_inside_a_submodule_are_not_ours(self):
        write(self.root, ".gitmodules", '[submodule "libs/core"]\n\tpath = libs/core\n\turl = https://git.acme.corp/core.git\n')
        write(self.root, "libs/core/CMakeLists.txt", "find_package(ZLIB EXACT 1.2.11)\n")
        write(self.root, "libs/core/core.c", "#include <openssl/ssl.h>\n")
        self.assertEqual(set(by_name(CppInferrer().infer(self.root))), {"core"})

    def test_externals_directory_is_a_vendor_directory(self):
        write(self.root, "Externals/zlib/zlib.h", '#define ZLIB_VERSION "1.2.11"\n')
        dep = by_name(CppInferrer().infer(self.root))["zlib"]
        self.assertEqual((dep.version, dep.confidence), ("1.2.11", "B"))


class TestVersionSniffingPatterns(unittest.TestCase):
    """Real-world layouts seen in opencv/3rdparty."""

    def sniff(self, name, files):
        with tempfile.TemporaryDirectory() as tmp:
            for rel, text in files.items():
                write(tmp, f"{name}/{rel}", text)
            return sniff_vendored_version(os.path.join(tmp, name), name)

    def test_cmake_set_version_literal(self):
        self.assertEqual(self.sniff("libjpeg-turbo", {"CMakeLists.txt": "project(${X} C)\nset(VERSION 3.1.2)\n"}), "3.1.2")

    def test_cmake_major_minor_micro_parts(self):
        cmake = 'set(LIBTIFF_MAJOR_VERSION "4")\nset(LIBTIFF_MINOR_VERSION "7")\nset(LIBTIFF_MICRO_VERSION "2")\n'
        self.assertEqual(self.sniff("libtiff", {"CMakeLists.txt": cmake}), "4.7.2")

    def test_header_parts_on_consecutive_lines(self):
        header = "#define SPNG_VERSION_MAJOR 0\n#define SPNG_VERSION_MINOR 7\n#define SPNG_VERSION_PATCH 4\n"
        self.assertEqual(self.sniff("libspng", {"spng.h": header}), "0.7.4")

    def test_header_in_directory_named_after_library(self):
        header = "#define FLATBUFFERS_VERSION_MAJOR 25\n#define FLATBUFFERS_VERSION_MINOR 9\n#define FLATBUFFERS_VERSION_REVISION 23\n"
        self.assertEqual(self.sniff("flatbuffers", {"include/flatbuffers/base.h": header}), "25.9.23")

    def test_banner_comment(self):
        self.assertEqual(self.sniff("libpng", {"png.h": "/* png.h - libpng version 1.6.57\n */\n"}), "1.6.57")

    def test_readme_version_line(self):
        self.assertEqual(self.sniff("protobuf", {"README.md": "# Protocol Buffers\nVersion: 3.19.1\n"}), "3.19.1")

    def test_macro_naming_the_library_beats_the_wrapped_one(self):
        header = '#define ZLIB_VERSION "1.3.1.zlib-ng"\n#define ZLIBNG_VERSION "2.2.1"\n'
        self.assertEqual(self.sniff("zlib-ng", {"zlib.h.in": header}), "2.2.1")

    def test_most_specific_unnamed_version_wins(self):
        files = {"include/ittnotify.h": "#define ITT_MAJOR 3\n#define ITT_MINOR 0\n",
                 "src/ittnotify_config.h": "#define API_VERSION_NUM 3.25.4\n"}
        self.assertEqual(self.sniff("ittnotify", files), "3.25.4")

    def test_compiler_and_cmake_versions_are_not_library_versions(self):
        self.assertIsNone(self.sniff("foo", {"CMakeLists.txt": "set(CMAKE_CXX_COMPILER_VERSION 12.2.0)\ncmake_minimum_required(VERSION 3.5)\n"}))


class TestCustomConfigureScript(unittest.TestCase):
    CONFIGURE = (
        "#!/bin/sh\n"
        'enabled libx264 && require_pkg_config libx264 "x264 >= 0.150" x264.h x264_encoder_encode\n'
        'enabled libdav1d && require_pkg_config libdav1d "dav1d >= 1.0.0" "dav1d/dav1d.h" dav1d_version\n'
        'enabled libmp3lame && require libmp3lame lame/lame.h lame_set_VBR_quality -lmp3lame\n'
        'check_pkg_config bcrypt_lib bcrypt "bcrypt.h" BCryptGenRandom\n'
    )

    def infer(self, sources):
        with tempfile.TemporaryDirectory() as tmp:
            write(tmp, "configure", self.CONFIGURE)
            for rel, text in sources.items():
                write(tmp, rel, text)
            return by_name(infer_dependencies(tmp))

    def test_declared_libraries_used_by_the_source_become_components(self):
        found = self.infer({"libavcodec/libx264.c": "#include <x264.h>\n", "libavcodec/libdav1d.c": '#include <dav1d/dav1d.h>\n'})
        self.assertEqual(found["x264"].constraint, ">=0.150")
        self.assertIsNone(found["x264"].version)
        self.assertIn("dav1d", found)
        self.assertTrue(any(e.startswith("configure:") for e in found["x264"].evidence))

    def test_require_form_names_the_library_from_the_link_flag(self):
        found = self.infer({"libavcodec/libmp3lame.c": "#include <lame/lame.h>\n"})
        self.assertIn("mp3lame", found)

    def test_declared_but_never_included_is_not_reported(self):
        self.assertNotIn("x264", self.infer({"main.c": "int main(void){return 0;}\n"}))

    def test_platform_sdk_libraries_are_not_dependencies(self):
        self.assertNotIn("bcrypt", self.infer({"compat/w32.c": "#include <bcrypt.h>\n"}))

    def test_repo_directory_makes_header_first_party(self):
        found = self.infer({"libavutil/avutil.h": "", "libavcodec/a.c": "#include <libavutil/ffversion.h>\n"})
        self.assertNotIn("ffmpeg", found)

    def test_repo_shipping_a_packages_header_dir_is_not_a_dependency_on_it(self):
        with tempfile.TemporaryDirectory() as tmp:
            write(tmp, "modules/core/include/opencv2/core.hpp", "")
            write(tmp, "samples/CMakeLists.txt", "find_package(OpenCV REQUIRED)\n")
            self.assertNotIn("opencv", by_name(infer_dependencies(tmp)))

    def test_vendored_known_package_merges_with_its_include_identity(self):
        with tempfile.TemporaryDirectory() as tmp:
            write(tmp, "3rdparty/libjpeg-turbo/CMakeLists.txt", "set(VERSION 3.1.2)\n")
            write(tmp, "src/a.c", "#include <jpeglib.h>\n")
            found = by_name(infer_dependencies(tmp))
            self.assertEqual(found["libjpeg-turbo"].version, "3.1.2")


class TestLibjpegIsNotLibjpegTurbo(unittest.TestCase):
    def test_turbo_is_its_own_package_and_replaces_the_versionless_api_entry(self):
        with tempfile.TemporaryDirectory() as tmp:
            write(tmp, "3rdparty/libjpeg-turbo/CMakeLists.txt", "set(VERSION 3.1.2)\n")
            write(tmp, "src/a.c", "#include <jpeglib.h>\n")
            found = by_name(infer_dependencies(tmp))
            self.assertEqual(found["libjpeg-turbo"].version, "3.1.2")
            self.assertEqual(found["libjpeg-turbo"].purl, "pkg:conan/libjpeg-turbo@3.1.2")
            self.assertNotIn("libjpeg", found)  # IJG libjpeg advisories must not be matched against 3.x

    def test_plain_jpeglib_include_stays_libjpeg(self):
        with tempfile.TemporaryDirectory() as tmp:
            write(tmp, "src/a.c", "#include <jpeglib.h>\n")
            self.assertIn("libjpeg", by_name(infer_dependencies(tmp)))


class TestOpencvStyleGaps(unittest.TestCase):
    def infer(self, files):
        with tempfile.TemporaryDirectory() as tmp:
            for rel, text in files.items():
                write(tmp, rel, text)
            return by_name(infer_dependencies(tmp))

    def test_windows_backslash_includes_resolve_to_first_party_files(self):
        found = self.infer({"modules/core/include/opencv2/core.hpp": "", "src/a.cpp": '#include "opencv2\\core.hpp"\n'})
        self.assertEqual(found, {})

    def test_optional_backends_are_reported_without_a_registry_purl(self):
        found = self.infer({"src/a.cpp": "#include <cudnn.h>\n#include <gst/gst.h>\n#include <jxl/decode.h>\n"
                                           "#include <onnxruntime_cxx_api.h>\n#include <va/va.h>\n"})
        for name in ("cudnn", "gstreamer", "libjxl", "onnxruntime", "libva"):
            self.assertIn(name, found)
            self.assertTrue(found[name].purl.startswith("pkg:generic/"), found[name].purl)
            self.assertFalse(found[name].lookup_eligible)

    def test_packages_on_conan_center_keep_conan_purls(self):
        found = self.infer({"src/a.cpp": "#include <zlib.h>\n"})
        self.assertEqual(found["zlib"].purl, "pkg:conan/zlib")

    def test_a_versioned_non_registry_package_is_still_never_looked_up(self):
        from aspm_cli.inference.cpp import _conan_purl
        self.assertEqual(_conan_purl("onnxruntime", "1.17.0"), "pkg:generic/onnxruntime@1.17.0")


class TestOsLibrariesAndPlatformSdks(unittest.TestCase):
    """Found by scanning wxWidgets: OS/desktop libraries were invisible, and a 'gtk/' port directory hid GTK."""

    def infer(self, files):
        with tempfile.TemporaryDirectory() as tmp:
            for rel, text in files.items():
                write(tmp, rel, text)
            return by_name(infer_dependencies(tmp))

    def test_os_libraries_map_to_components(self):
        for header, name in (("X11/Xlib.h", "libx11"), ("X11/extensions/Xinerama.h", "libxinerama"), ("X11/xpm.h", "libxpm"),
                             ("gdk/gdk.h", "gtk"), ("glib.h", "glib"), ("gio/gio.h", "glib"), ("pango/pango.h", "pango"),
                             ("webkit2/webkit2.h", "webkit2gtk"), ("libnotify/notify.h", "libnotify"),
                             ("libsecret/secret.h", "libsecret"), ("xkbcommon/xkbcommon.h", "xkbcommon"),
                             ("wayland-egl.h", "wayland"), ("cairo-xlib.h", "cairo"), ("SDL3/SDL.h", "sdl"),
                             ("mspack.h", "libmspack"), ("QtWidgets/QApplication", "qt"), ("QApplication", "qt")):
            self.assertEqual(package_for_header(header), name, header)
            self.assertFalse(is_system_header(header), header)

    def test_platform_sdk_headers_are_not_dependencies(self):
        for header in ("shlwapi.h", "ole2.h", "d2d1.h", "wininet.h", "CoreFoundation/CoreFoundation.h", "IOKit/IOKitLib.h",
                       "AppKit/AppKit.h", "Carbon/Carbon.h", "WebKit/WebKit.h",
                       "TargetConditionals.h", "cxxabi.h", "vector", "string"):
            self.assertTrue(is_system_header(header), header)

    def test_directory_named_like_an_os_library_does_not_hide_it(self):
        found = self.infer({
            "include/wx/gtk/window.h": '#include <gtk/gtk.h>\n#include <X11/Xlib.h>\n',
            "src/x11/app.cpp": '#include <X11/Xlib.h>\n',
            "src/gtk/app.cpp": '#include <gtk/gtk.h>\n',
        })
        self.assertIn("gtk", found)
        self.assertIn("libx11", found)

    def test_a_repo_that_ships_the_real_headers_is_still_first_party(self):
        found = self.infer({"gtk/gtk.h": "", "src/a.c": "#include <gtk/gtk.h>\n"})
        self.assertNotIn("gtk", found)

    def test_unknown_pkg_config_modules_are_listed_with_their_constraint(self):
        found = self.infer({
            "configure.ac": "PKG_CHECK_MODULES(FOO, [libfrobnicate-2 >= 1.4 libother], [x=1])\n"
                            "PKG_CHECK_MODULES(VAR, [$dynamic >= 1.3.1])\n",
            "src/a.c": "",
        })
        self.assertIn("libfrobnicate", found)
        self.assertEqual(found["libfrobnicate"].constraint, ">=1.4")
        self.assertIn("libother", found)
        self.assertEqual(found["libfrobnicate"].purl, "pkg:generic/libfrobnicate")
        self.assertFalse(found["libfrobnicate"].lookup_eligible)
        self.assertNotIn("1.3.1", found)

    def test_cmake_pkg_check_modules_and_unknown_find_package(self):
        found = self.infer({
            "CMakeLists.txt": "project(Demo)\nfind_package(PkgConfig)\nfind_package(Threads)\nfind_package(Demo)\n"
                              "find_package(Frobnicator 2.1 REQUIRED)\npkg_check_modules(SM IMPORTED_TARGET sm>=1.2 libnotify)\n",
            "src/a.cpp": "",
        })
        self.assertIn("frobnicator", found)
        self.assertEqual(found["frobnicator"].constraint, ">=2.1")
        self.assertIn("libsm", found)
        self.assertIn("libnotify", found)
        for tool in ("pkgconfig", "threads", "demo"):
            self.assertNotIn(tool, found)

    def test_submodule_and_include_share_one_identity(self):
        with tempfile.TemporaryDirectory() as tmp:
            write(tmp, ".gitmodules", '[submodule "src/png"]\n\tpath = src/png\n\turl = https://github.com/acme/libpng.git\n')
            write(tmp, "src/png/README", "x")
            write(tmp, "src/a.c", "#include <png.h>\n")
            found = by_name(infer_dependencies(tmp))
            self.assertIn("libpng", found)
            self.assertNotIn("png", found)
            self.assertEqual(sum(1 for n in found if n in ("png", "libpng")), 1)

    def test_data_file_includes_are_not_counted(self):
        with tempfile.TemporaryDirectory() as tmp:
            write(tmp, "src/a.cpp", '#include "icon.xpm"\n#include <data.inc>\n')
            self.assertEqual(infer_dependencies(tmp).unresolved_includes, {})


class TestPlatformComponentsAndSdkHeaders(unittest.TestCase):
    """Standard library / libc / OS SDKs / build tools are reported (one component per family), not dropped."""

    def infer(self, files, **env):
        old = {k: os.environ.get(k) for k in env}
        os.environ.update(env)
        try:
            with tempfile.TemporaryDirectory() as tmp:
                for rel, text in files.items():
                    write(tmp, rel, text)
                return by_name(infer_dependencies(tmp))
        finally:
            for k, v in old.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v

    def test_families_are_versionless_flagged_and_never_looked_up(self):
        found = self.infer({"a.cpp": '#include <iostream>\n#include <stdio.h>\n#include <unistd.h>\n#include <sys/socket.h>\n'
                                     '#include <windows.h>\n#include <shlwapi.h>\n#include <CoreFoundation/CoreFoundation.h>\n'
                                     '#include <linux/futex.h>\n#include <immintrin.h>\n#include <jni.h>\n'})
        self.assertEqual(set(found), {"cpp-standard-library", "c-standard-library", "posix-libc", "windows-sdk", "apple-sdk",
                                      "linux-kernel-headers", "compiler-runtime", "android-ndk"})
        dep = found["posix-libc"]
        self.assertIsNone(dep.version)
        self.assertFalse(dep.lookup_eligible)
        self.assertEqual(dep.purl, "pkg:generic/posix-libc")
        comp = dep.to_component()
        props = {p["name"]: p["value"] for p in comp["properties"]}
        self.assertEqual(props["accuknox:inferred"], "platform")
        self.assertEqual(props["accuknox:category"], "platform-sdk")
        self.assertIn("unistd.h", props["accuknox:evidence"])
        self.assertTrue(comp["description"])
        self.assertEqual({"language-runtime"}, {
            {p["name"]: p["value"] for p in found[n].to_component()["properties"]}["accuknox:category"]
            for n in ("cpp-standard-library", "c-standard-library")})

    def test_language_standard_is_recorded_as_constraint(self):
        found = self.infer({"CMakeLists.txt": "set(CMAKE_CXX_STANDARD 17)\n", "a.cpp": "#include <vector>\n"})
        self.assertEqual(found["cpp-standard-library"].constraint, "C++17")

    def test_first_party_header_with_a_system_name_is_not_a_platform_hit(self):
        found = self.infer({"include/types.h": "", "a.cpp": '#include "types.h"\n#include "stat.h"\n', "stat.h": ""})
        self.assertEqual(found, {})

    def test_autoconf_probe_header_is_not_a_dependency(self):
        self.assertEqual(self.infer({"a.c": "#include <ac_nonexistent.h>\n"}), {})

    def test_platform_components_can_be_switched_off(self):
        self.assertEqual(self.infer({"a.cpp": "#include <vector>\n#include <unistd.h>\n"}, ACCUKNOX_INFER_PLATFORM="off"), {})

    def test_build_files_name_libc_windows_apple_and_tools(self):
        found = self.infer({"CMakeLists.txt": "find_package(Threads REQUIRED)\nfind_package(Doxygen)\nfind_package(Gettext)\n",
                            "configure.ac":
                            "AC_CHECK_LIB([dl], [dlopen])\nAC_CHECK_LIB([ole32], [CoInitialize])\nAC_CHECK_LIB(iokit, f)\n"})
        self.assertEqual({"posix-libc", "windows-sdk", "apple-sdk", "doxygen", "gettext"}, set(found))
        self.assertEqual(found["doxygen"].category, "build-tool")
        self.assertEqual(found["doxygen"].kind, "platform")
        self.assertIn("links:", found["posix-libc"].evidence[0])

    def test_ac_check_lib_names_a_real_library(self):
        found = self.infer({"a.c": "int main(){}\n", "configure.ac": "AC_CHECK_LIB([jbig], [jbg_dec_init], [have=1])\nAC_CHECK_LIB(gif, DGifOpen)\n"
                                            "AC_SEARCH_LIBS(readline, [readline edit])\nAC_CHECK_LIB([m], [pow])\n"})
        self.assertEqual(set(found), {"jbig", "giflib", "readline", "posix-libc", "libedit"})
        self.assertEqual(found["jbig"].purl, "pkg:conan/jbig")

    def test_sdks_without_a_registry_entry_are_named_from_their_headers(self):
        found = self.infer({"a.cpp": '#include "include/cef_app.h"\n#include "include/cef_browser.h"\n#include <WebView2.h>\n'
                                     '#include <WebView2EnvironmentOptions.h>\n#include <gif_lib.h>\n#include <jbig.h>\n'
                                     '#include <GL/gl.h>\n#include <alsa/asoundlib.h>\n#include <Python.h>\n',
                            "include/readme.txt": ""})
        self.assertEqual({"cef", "webview2", "giflib", "jbig", "opengl", "libalsa", "python"}, set(found))
        self.assertEqual(found["cef"].purl, "pkg:generic/cef")  # not on Conan Center: never looked up
        self.assertEqual(found["giflib"].purl, "pkg:conan/giflib")

    def test_unmapped_header_under_a_generic_directory_is_still_reported_unresolved(self):
        with tempfile.TemporaryDirectory() as tmp:
            write(tmp, "include/own.h", "")
            write(tmp, "a.cpp", '#include "include/mystery_sdk.h"\n#include "include/own.h"\n')
            result = infer_dependencies(tmp)
        self.assertIn("include/mystery_sdk.h", result.unresolved_includes)
        self.assertNotIn("include/own.h", result.unresolved_includes)

    def test_api_compat_macro_in_a_comment_is_not_a_version(self):
        with tempfile.TemporaryDirectory() as tmp:
            write(tmp, "jpeg/jpeglib.h", "#define JPEG_LIB_VERSION  100 /* Compatibility version 10.0 */\n")
            self.assertIsNone(sniff_vendored_version(os.path.join(tmp, "jpeg"), "jpeg"))

    def test_qt_headers_are_not_the_cpp_standard_library(self):
        found = self.infer({"a.cpp": "#include <QtGlobal>\n#include <QApplication>\n#include <vector>\n"})
        self.assertEqual(set(found), {"qt", "cpp-standard-library"})
        self.assertNotIn("QtGlobal", found["cpp-standard-library"].evidence[0])

    def test_cef_helper_subdirectories_are_cef(self):
        found = self.infer({"a.cpp": '#include "include/wrapper/cef_helpers.h"\n#include "include/base/cef_lock.h"\n'})
        self.assertEqual(set(found), {"cef"})

    def test_vendored_tree_named_by_its_own_build_files_wins_over_the_repo_name(self):
        # a submodule called libjpeg-turbo whose configure.ac says AC_INIT([libjpeg]) is IJG libjpeg, not libjpeg-turbo
        with tempfile.TemporaryDirectory() as tmp:
            write(tmp, ".gitmodules", '[submodule "src/jpeg"]\n\tpath = src/jpeg\n\turl = https://github.com/acme/libjpeg-turbo.git\n')
            write(tmp, "src/jpeg/configure.ac", "AC_INIT([libjpeg], [10.0.0])\n")
            write(tmp, "a.cpp", "int main(){}\n")
            deps = by_name(infer_dependencies(tmp))
        self.assertIn("libjpeg", deps)
        self.assertNotIn("libjpeg-turbo", deps)
        self.assertEqual(deps["libjpeg"].version, "10.0.0")
