# -*- mode: python ; coding: utf-8 -*-
import json
import os

# A partner build carries aspm_cli/_brand.json (packaging/brand_build.py) and names the binary after
# the brand's command. Without it, this is the AccuKnox binary, as before.
_brand_file = os.path.join('aspm_cli', '_brand.json')
_datas = [('aspm_cli/certin/cert_in_rules.json', 'aspm_cli/certin'), ('aspm_cli/inference/header_map.json', 'aspm_cli/inference'), ('aspm_cli/dast_runner/*.py', 'aspm_cli/dast_runner'), ('aspm_cli/dast_runner/release.txt', 'aspm_cli/dast_runner')]
_name = 'accuknox-aspm-scanner'
if os.path.isfile(_brand_file):
    _datas.append((_brand_file, 'aspm_cli'))
    with open(_brand_file, encoding='utf-8') as _f:
        _name = json.load(_f)['command_name']


a = Analysis(
    ['aspm_cli/cli.py'],
    pathex=[],
    binaries=[],
    datas=_datas,
    hiddenimports=[],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    noarchive=False,
    optimize=0,
)
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name=_name,
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=True,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
)
