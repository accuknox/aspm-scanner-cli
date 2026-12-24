#!/usr/bin/env python3
"""Pick the brand a build ships as, before `python -m build` or PyInstaller runs.

    python packaging/brand_build.py --brand /path/to/partner.json   # writes aspm_cli/_brand.json
    python packaging/brand_build.py --brand accuknox                # removes it: a plain checkout is AccuKnox
    python packaging/brand_build.py --print command_name

setup.py and accuknox-aspm-scanner.spec read aspm_cli/_brand.json for the package name, the command
name and the binary name. The profile is checked against aspm_cli/brand.py before it is written.
"""
import argparse
import importlib.util
import json
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BRANDS = ROOT / "brands"
TARGET = ROOT / "aspm_cli" / "_brand.json"


def _brand_module():
    # Load aspm_cli/brand.py on its own, so this script needs none of the CLI's dependencies.
    spec = importlib.util.spec_from_file_location("_aspm_brand", ROOT / "aspm_cli" / "brand.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module  # dataclasses look the module up while building the class
    spec.loader.exec_module(module)
    return module


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--brand", help="a brand id from brands/ (accuknox), or the path of a profile .json file")
    parser.add_argument("--print", dest="key", help="print one value of the current build's brand")
    args = parser.parse_args(argv)
    brand_mod = _brand_module()

    if args.brand:
        by_path = args.brand.endswith(".json")
        source = Path(args.brand).resolve() if by_path else BRANDS / f"{args.brand}.json"
        if not source.is_file():
            known = ", ".join(sorted(p.stem for p in BRANDS.glob("*.json")))
            parser.error(f"no brand profile at {source} (brand ids here: {known})")
        data = json.loads(source.read_text(encoding="utf-8"))
        brand = brand_mod.brand_from_dict(data)
        if not by_path and brand.id != args.brand:
            parser.error(f"{source.name} has id '{brand.id}', expected '{args.brand}'")
        # setuptools keeps a copy of the package in build/; a file left there from another brand's
        # build would ship in this one. Start every brand from a clean tree.
        for stale in [ROOT / "build", *ROOT.glob("*.egg-info")]:
            shutil.rmtree(stale, ignore_errors=True)
        if brand.is_accuknox:
            if brand != brand_mod.ACCUKNOX:
                parser.error("brands/accuknox.json differs from the AccuKnox defaults in aspm_cli/brand.py")
            TARGET.unlink(missing_ok=True)
        else:
            TARGET.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
        print(f"brand: {brand.id} ({brand.command_name})", file=sys.stderr)

    if args.key:
        current = json.loads(TARGET.read_text(encoding="utf-8")) if TARGET.is_file() else None
        brand = brand_mod.brand_from_dict(current) if current else brand_mod.ACCUKNOX
        print(getattr(brand, args.key))


if __name__ == "__main__":
    main()
