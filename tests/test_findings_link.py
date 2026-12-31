from datetime import datetime, timezone
from urllib.parse import parse_qs, urlsplit

from aspm_cli.utils.findings_link import command_scan_asset, findings_url, ui_base_url

START = datetime(2026, 12, 28, 8, 17, 24, tzinfo=timezone.utc)
NOW = datetime(2026, 12, 28, 8, 20, 0, tzinfo=timezone.utc)


def test_cspm_host_becomes_app_host():
    assert ui_base_url("https://cspm.demo.accuknox.com") == "https://app.demo.accuknox.com"


def test_bare_host_gets_https():
    assert ui_base_url("cspm.example.com") == "https://app.example.com"


def test_non_cspm_host_is_kept_and_port_preserved():
    assert ui_base_url("http://localhost:8000") == "http://localhost:8000"


def test_no_endpoint_gives_none():
    assert ui_base_url(None) is None


def test_link_uses_display_name_and_window():
    url = findings_url("sast", "https://app.demo.accuknox.com", START, now=NOW)
    parts = urlsplit(url)
    assert parts.path == "/issues/findings"
    query = parse_qs(parts.query)
    assert query["vulnerability__data_type"] == ["sg"]
    begin, end = query["last_seen"][0].split(",")
    assert begin == "2026-12-28T08:12:24.000Z"   # 5 minutes before the scan start
    assert end == "2026-12-28T09:20:00.000Z"     # now + 1 hour


def test_display_names_follow_scan_type():
    assert parse_qs(urlsplit(findings_url("container", "https://x", START, NOW)).query)["vulnerability__data_type"] == ["trivy"]
    assert parse_qs(urlsplit(findings_url("sca", "https://x", START, NOW)).query)["vulnerability__data_type"] == ["trivy-sca"]
    assert parse_qs(urlsplit(findings_url("ml", "https://x", START, NOW)).query)["vulnerability__data_type"] == ["MLChecks"]


def test_unknown_scan_type_gives_no_link():
    assert findings_url("nonexistent", "https://x", START, NOW) is None


def test_asset_name_limits_the_link_to_that_asset():
    url = findings_url("sca", "https://app.demo.accuknox.com", START, NOW, asset_name="findings-link-test")
    assert parse_qs(urlsplit(url).query)["asset__name"] == ["findings-link-test"]


def test_sast_asset_is_the_repository_name():
    assert command_scan_asset("sast", "https://github.com/accuknox/findings-link-test.git", "main") == "findings-link-test"


def test_iac_asset_is_org_repo_and_branch():
    assert command_scan_asset("iac", "https://github.com/accuknox/findings-link-test.git", "main") == "accuknox/findings-link-test:main"


def test_iac_asset_without_branch_is_org_repo():
    assert command_scan_asset("iac", "https://github.com/accuknox/findings-link-test", None) == "accuknox/findings-link-test"


def test_sbom_asset_is_project_and_asset_name_in_the_link():
    url = findings_url("sbom", "https://app.demo.accuknox.com", START, NOW, asset_name="findings-link-test/findings-link-sbom")
    assert parse_qs(urlsplit(url).query)["asset__name"] == ["findings-link-test/findings-link-sbom"]


def test_no_repo_means_no_asset():
    assert command_scan_asset("sast", None, "main") is None


def test_unsupported_scan_type_has_no_asset():
    assert command_scan_asset("container", "https://github.com/accuknox/findings-link-test.git", "main") is None


def test_no_asset_name_means_no_asset_filter():
    url = findings_url("sca", "https://app.demo.accuknox.com", START, NOW)
    assert "asset__name" not in url


def test_special_characters_are_encoded():
    url = findings_url("iac", "https://x", START, NOW)
    assert "IAC+Scan" in url or "IAC%20Scan" in url
    assert "%3A" in url  # colons in the timestamps are encoded
