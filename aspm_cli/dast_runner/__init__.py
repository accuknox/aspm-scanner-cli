"""DAST scans with login, TOTP and API support. Runs inside the DAST container, which provides requests and PyYAML.

The CLI mounts this package and sends the scan settings as JSON on stdin (see aspm_cli/scan/dast.py).
Ported from the AccuKnox platform; api_auth.py and api_daemon.py are kept close to it so fixes carry over.
"""
