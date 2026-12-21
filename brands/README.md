# Brand Profiles

A brand profile names one build of this CLI: the command and package name, the environment variable
prefix, the download host, the SBOM vendor, the install folders, and the commands, scan types and
tools the build ships. `aspm_cli/brand.py` lists every key.

`accuknox.json` is the only profile in this repository. It must keep today's values exactly, and
`tests/test_brand.py` checks it against the built-in defaults. A checkout without
`aspm_cli/_brand.json` is this brand.

A partner profile lives outside this repository, in the partner's own build. Pass its path to the
build:

```bash
python packaging/brand_build.py --brand /path/to/partner.json   # writes aspm_cli/_brand.json
python -m build --wheel
python packaging/brand_build.py --brand accuknox                 # back to AccuKnox
```

`tests/fixtures/partner_example.json` is a made-up partner used by the tests.
