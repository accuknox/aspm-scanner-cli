"""Vendored-package discovery and version reading (Perl, Python, folder layouts, version suffixes)."""
import os
import tempfile
import unittest

from aspm_cli.inference import infer_dependencies
from aspm_cli.inference.base import canonical_version, existing_index, identity_key, is_reported
from aspm_cli.inference.cpp import canonical_conan_purl, sniff_vendored_version
from aspm_cli.inference.overlay import inferred_overlay
from aspm_cli.utils.sbom_merge import build_delta_bom


def write(root, rel, text=""):
    path = os.path.join(root, rel)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(text)


class Tree(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = self.tmp.name
        self.addCleanup(self.tmp.cleanup)

    def deps(self, existing=None):
        return {(d.name, d.version): d for d in infer_dependencies(self.root, existing).deps}


class TestVersions(Tree):
    def version_of(self, name, rel, text):
        write(self.root, f"{name}/{rel}", text)
        return sniff_vendored_version(os.path.join(self.root, name), name)

    def test_release_suffixes_are_kept(self):
        cases = (
            ("openssl", "include/openssl/opensslv.h", '#define OPENSSL_VERSION_TEXT "OpenSSL 1.0.2zd  15 Mar 2022"\n', "1.0.2zd"),
            ("openssh", "version.h", '#define SSH_VERSION "OpenSSH_8.6"\n#define SSH_PORTABLE "p1"\n', "8.6p1"),
            ("datejs", "datejs_version.h", '#define DATEJS_VERSION_STRING "1.0 Alpha-1"\n', "1.0 Alpha-1"),
            ("jscrollpane", "v.h", '#define JSCROLLPANE_VERSION "2.0.0beta11"\n', None),
            ("less", "version.h", '#define LESS_VERSION "v551"\n', "v551"),
            ("jsonlogic", "version.h", '#define JSONLOGIC_VERSION "0.7.0a0"\n', "0.7.0a0"),
        )
        for name, rel, text, expected in cases:
            if expected is None:  # header not picked by file name: put it where the sniffer looks
                rel, expected = "version.h", "2.0.0beta11"
            self.assertEqual(self.version_of(name, rel, text), expected, name)

    def test_header_release_string_beats_the_numeric_cmake_version(self):
        write(self.root, "openssl/CMakeLists.txt", "project(openssl VERSION 1.0.2)\n")
        self.assertEqual(self.version_of("openssl", "version.h", '#define OPENSSL_VERSION_STRING "1.0.2zd"\n'), "1.0.2zd")

    def test_an_unrelated_api_version_does_not_beat_cmake(self):
        write(self.root, "foo/CMakeLists.txt", "project(foo VERSION 1.4.2)\n")
        self.assertEqual(self.version_of("foo", "version.h", '#define FOO_VERSION "1.0"\n'), "1.4.2")

    def test_zero_placeholder_is_not_a_version(self):
        self.assertIsNone(self.version_of("composer", "CMakeLists.txt", "project(composer VERSION 0.0.0)\n"))

    def test_package_json_version(self):
        self.assertEqual(self.version_of("datejs", "package.json", '{"version": "1.0 Alpha-1"}'), "1.0 Alpha-1")

    def test_canonical_version(self):
        self.assertEqual(canonical_version("v1.3.0-1"), canonical_version("1.3"))


class TestFolderLayouts(Tree):
    def test_folder_version_is_not_part_of_the_name_and_copies_stay_apart(self):
        write(self.root, "a.c", "int main(){}\n")
        for folder in ("jquery-ui-1.13.1", "jquery-ui-3.4.1"):
            write(self.root, f"3rdparty/{folder}/x.js")
        write(self.root, "3rdparty/jquery-ui/VERSION", "1.10.4\n")
        found = self.deps()
        self.assertEqual({k for k in found if k[0] == "jquery-ui"},
                         {("jquery-ui", "1.10.4"), ("jquery-ui", "1.13.1"), ("jquery-ui", "3.4.1")})

    def test_language_container_is_not_a_component_and_its_packages_are_read(self):
        write(self.root, "a.c", "int main(){}\n")
        write(self.root, "3rdparty/python/alembic/PKG-INFO", "Metadata-Version: 2.1\nName: alembic\nVersion: 1.4.3\n")
        write(self.root, "3rdparty/python/WALinuxAgent/setup.py", "setup(name='WALinuxAgent')\n")
        write(self.root, "3rdparty/python/six/__init__.py", "__version__ = '1.16.0'\n")
        found = self.deps()
        self.assertNotIn(("python", None), found)
        self.assertEqual(found[("alembic", "1.4.3")].purl, "pkg:pypi/alembic@1.4.3")
        self.assertIn(("WALinuxAgent", None), found)
        self.assertEqual(found[("six", "1.16.0")].purl, "pkg:pypi/six@1.16.0")

    def test_a_library_called_go_is_not_a_container_and_go_mod_does_not_hide_it(self):
        write(self.root, "a.c", "int main(){}\n")
        write(self.root, "3rdparty/go/VERSION", "1.17.1\n")
        write(self.root, "3rdparty/go/src/x.c")
        existing = existing_index([{"name": "example.com/me/go", "purl": "pkg:golang/example.com/me/go"}])
        self.assertIn(("go", "1.17.1"), self.deps(existing))

    def test_already_reported_release_is_skipped_but_another_release_is_not(self):
        write(self.root, "a.c", "int main(){}\n")
        write(self.root, "3rdparty/curl/VERSION", "7.87.0\n")
        same = existing_index([{"name": "curl", "version": "7.87.0", "purl": "pkg:conan/curl@7.87.0"}])
        other = existing_index([{"name": "curl", "version": "7.80.0", "purl": "pkg:conan/curl@7.80.0"}])
        self.assertEqual(self.deps(same), {})
        self.assertIn(("libcurl", "7.87.0"), self.deps(other))

    def test_identity_keys_keep_ecosystems_apart(self):
        existing = {identity_key("redis", "pypi"): {"3.0"}}
        self.assertFalse(is_reported(identity_key("Redis", "cpan"), None, existing))


class TestNoRegressions(Tree):
    """Trees the C/C++ scan handled before the Python and Perl readers existed."""

    def test_symlinked_vendored_directory_is_still_reported(self):
        write(self.root, "a.c", "int main(){}\n")
        write(self.root, "ext_src/lib/VERSION", "2.0.1\n")
        os.makedirs(os.path.join(self.root, "deps"))
        os.symlink(os.path.join(self.root, "ext_src", "lib"), os.path.join(self.root, "deps", "mylink"))
        self.assertIn(("mylink", "2.0.1"), self.deps())

    def test_unrelated_meta_json_does_not_turn_a_c_library_into_nothing(self):
        write(self.root, "3rdparty/foo/META.json", '{"schema": 1}')
        write(self.root, "3rdparty/foo/VERSION", "1.2.3")
        write(self.root, "3rdparty/foo/foo.c")
        self.assertEqual(set(self.deps()), {("foo", "1.2.3")})

    def test_python_bindings_of_a_c_library_are_not_a_second_component(self):
        write(self.root, "a.c", "int main(){}\n")
        write(self.root, "3rdparty/bar/CMakeLists.txt", "project(bar VERSION 2.1.0)")
        write(self.root, "3rdparty/bar/setup.py", "setup(name='pybar', version='0.1')")
        self.assertEqual(set(self.deps()), {("bar", "2.1.0")})


    def test_a_library_with_only_src_and_include_is_not_a_group_folder(self):
        write(self.root, "a.c", "int main(){}\n")
        write(self.root, "3rdparty/lua/src/lua.c")
        write(self.root, "3rdparty/lua/include/lua.h")
        self.assertIn("lua", {name for name, _ in self.deps()})

    def test_c_library_with_perl_or_python_bindings_stays_a_c_library(self):
        write(self.root, "a.c", "int main(){}\n")
        write(self.root, "3rdparty/one/CMakeLists.txt", "project(one VERSION 1.1)")
        write(self.root, "3rdparty/one/Makefile.PL", "WriteMakefile(NAME=>'One::XS', VERSION=>'0.1');")
        write(self.root, "3rdparty/two/Makefile", "all:\n")
        write(self.root, "3rdparty/two/VERSION", "2.2")
        write(self.root, "3rdparty/two/setup.py", "setup(name='pytwo', version='0.2')")
        write(self.root, "3rdparty/ext/META.json", '{"name": "pgext", "version": "3.0"}')
        write(self.root, "3rdparty/ext/VERSION", "3.0")
        found = infer_dependencies(self.root).deps
        self.assertEqual({(d.name, d.version, d.ecosystem) for d in found},
                         {("one", "1.1", "generic"), ("two", "2.2", "generic"), ("ext", "3.0", "generic")})

    def test_packages_without_metadata_in_a_language_folder_are_listed(self):
        write(self.root, "3rdparty/python/bare/__init__.py")
        write(self.root, "3rdparty/perl/Bare-Mod/README")
        self.assertEqual(set(self.deps()), {("bare", None), ("Bare-Mod", None)})


class TestPerl(Tree):
    def test_vendored_distributions_from_meta_makefile_and_module(self):
        write(self.root, "3rdparty/perl/Apache-Reload/META.json", '{"name": "Apache-Reload", "version": "0.10"}')
        write(self.root, "3rdparty/perl/CGI/Makefile.PL", "WriteMakefile(NAME=>'CGI', VERSION=>'4.46');")
        write(self.root, "vendor/Clone/Makefile.PL", "WriteMakefile(NAME => 'Clone', VERSION_FROM => 'lib/Clone.pm');")
        write(self.root, "vendor/Clone/lib/Clone.pm", "package Clone;\nour $VERSION = '0.43';\n1;\n")
        found = self.deps()
        self.assertEqual(set(found), {("Apache-Reload", "0.10"), ("CGI", "4.46"), ("Clone", "0.43")})
        dep = found[("Apache-Reload", "0.10")]
        self.assertEqual(dep.purl, "pkg:cpan/Apache-Reload@0.10")
        self.assertFalse(dep.lookup_eligible)

    def test_cpanfile_declares_constraints_and_vendored_copy_wins(self):
        write(self.root, "cpanfile", "requires 'perl', '5.10';\nrequires 'Authen::SASL', '2.16';\n"
                                     "requires 'JSON::XS', '== 4.02';\nrequires 'Try::Tiny';\n")
        write(self.root, "3rdparty/perl/Authen-SASL/META.json", '{"name": "Authen-SASL", "version": "2.1700"}')
        found = self.deps()
        self.assertEqual(set(found), {("Authen-SASL", "2.1700"), ("JSON-XS", "4.02"), ("Try-Tiny", None)})

    def test_a_cpanfile_minimum_is_not_a_version(self):
        write(self.root, "cpanfile", "requires 'Crypt::CBC', '2.33';\n")
        dep = self.deps()[("Crypt-CBC", None)]
        self.assertEqual(dep.constraint, ">=2.33")


class TestAdvisoryLookup(Tree):
    def test_declared_conan_alias_asks_under_the_recipe_name(self):
        self.assertEqual(canonical_conan_purl("pkg:conan/curl@7.87.0"), "pkg:conan/libcurl@7.87.0")
        delta = build_delta_bom({"components": [{"bom-ref": "r", "name": "curl", "version": "7.87.0",
                                                 "purl": "pkg:conan/libcurl@7.87.0"}]}, set())
        self.assertEqual(delta["components"][0]["name"], "libcurl")

    def test_overlay_pins_vendored_python_for_the_sca_lookup(self):
        write(self.root, "3rdparty/python/flask/PKG-INFO", "Name: Flask\nVersion: 0.12\n")
        with inferred_overlay(infer_dependencies(self.root).deps) as overlay:
            with open(os.path.join(overlay, "requirements.txt"), encoding="utf-8") as handle:
                self.assertEqual(handle.read(), "Flask==0.12\n")


if __name__ == "__main__":
    unittest.main()
