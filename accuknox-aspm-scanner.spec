# -*- mode: python ; coding: utf-8 -*-


a = Analysis(
    ['aspm_cli/cli.py'],
    pathex=[],
    binaries=[],
    datas=[('aspm_cli/certin/cert_in_rules.json', 'aspm_cli/certin'), ('aspm_cli/inference/header_map.json', 'aspm_cli/inference'), ('aspm_cli/dast_runner/*.py', 'aspm_cli/dast_runner'), ('aspm_cli/dast_runner/release.txt', 'aspm_cli/dast_runner')],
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
    name='accuknox-aspm-scanner',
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
