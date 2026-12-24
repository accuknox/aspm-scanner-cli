"""Package metadata comes from setup.cfg. A partner build (aspm_cli/_brand.json, written by
packaging/brand_build.py) only swaps the package name, the description, the author and the
command name, and drops dependencies its scan types never import. Without that file this is
exactly the AccuKnox package."""
import configparser
import json
from pathlib import Path

from setuptools import setup
from setuptools.dist import Distribution

_root = Path(__file__).resolve().parent
_brand_file = _root / "aspm_cli" / "_brand.json"

# Dependencies only one scan type imports, and only when that scan runs.
_SCAN_TYPE_ONLY_REQUIREMENTS = {"accuknox-sq-sast": "sq-sast"}


def _requirements(scan_types):
    cfg = configparser.ConfigParser()
    cfg.read(_root / "setup.cfg", encoding="utf-8")
    requirements = [r.strip() for r in cfg["options"]["install_requires"].splitlines() if r.strip()]
    if scan_types is None:
        return requirements
    return [
        r for r in requirements
        if _SCAN_TYPE_ONLY_REQUIREMENTS.get(r.split("@")[0].split("=")[0].strip(), None) in (None, *scan_types)
    ]


class _BrandDistribution(Distribution):
    """Applies the brand after setup.cfg is read, so an empty brand value clears the AccuKnox one."""

    def parse_config_files(self, *args, **kwargs):
        super().parse_config_files(*args, **kwargs)
        brand = json.loads(_brand_file.read_text(encoding="utf-8"))
        self.metadata.name = brand["package_name"]
        self.metadata.description = brand["description"]
        self.metadata.author = brand["author"]
        self.metadata.author_email = brand["author_email"] or None
        self.install_requires = _requirements(brand["scan_types"])
        self._finalize_requires()  # setuptools copies install_requires into the metadata here
        self.entry_points = {"console_scripts": [f"{brand['command_name']} = aspm_cli.cli:main"]}


if _brand_file.is_file():
    setup(distclass=_BrandDistribution)
else:
    setup()
