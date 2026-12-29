"""The Control Panel hosts the CLI may send its token and scan results to.

``ACCUKNOX_ALLOWED_ENDPOINTS`` lists them, separated by commas. Without it any host is allowed.
The list applies to the endpoint wherever it comes from: ``--endpoint``, ``ACCUKNOX_ENDPOINT``,
or the host named in the token's ``iss`` claim, which the CLI reads without verifying it; and to
the redirects the server answers with.

An entry is one of:

    cspm.example.com           that host, on any port
    cspm.example.com:8443      that host, on that port only
    *.example.com              any subdomain of example.com, not example.com itself
    10.0.0.5, [fd00::5]:8443   an IP address, with or without a port
    https://cspm.example.com   that host over https only (http:// works the same way)
"""
import ipaddress
import os
import re
from urllib.parse import urljoin

from urllib3.exceptions import LocationParseError
from urllib3.util import parse_url

ENV_VAR = "ACCUKNOX_ALLOWED_ENDPOINTS"

# The list used when ACCUKNOX_ALLOWED_ENDPOINTS is unset or blank, in the same format. Empty: any host.
# A packaged build can put its own hosts here; the variable still replaces them.
DEFAULT_ALLOWED_ENDPOINTS: tuple[str, ...] = ()

_DEFAULT_PORTS = {"http": 80, "https": 443}
_LABEL = r"[a-z0-9_](?:[a-z0-9_-]*[a-z0-9_])?"
_ENTRY = re.compile(
    rf"(?:(?P<scheme>https?)://)?"
    rf"(?P<host>(?P<wildcard>\*\.)?{_LABEL}(?:\.{_LABEL})*\.?|\[[0-9a-f:.]+\])"
    rf"(?::(?P<port>\d{{1,5}}))?/?"
)
# Never part of a host name, and URL parsers read them differently: urllib3, which requests uses, ends the
# host at a backslash and urllib.parse does not. An endpoint has no use for them, so they are refused
# rather than read one way or the other.
_UNSAFE = re.compile(r"[\\\s\x00-\x1f\x7f]")


class EndpointNotAllowed(ValueError):
    """The endpoint's host is not allowed, or the allowed list cannot be read."""


def _normal_host(host: str) -> str:
    host = host.lower().rstrip(".").strip("[]")
    try:
        return ipaddress.ip_address(host).compressed
    except ValueError:
        return host


def _parse_entry(entry: str):
    match = _ENTRY.fullmatch(entry.lower())
    port = int(match["port"]) if match and match["port"] else None
    if (
        not match
        or (port is not None and not 0 < port < 65536)
        or (match["wildcard"] and not re.search("[a-z]", match["host"]))  # "*.0.0.5" is not a domain
    ):
        raise EndpointNotAllowed(
            f"{ENV_VAR} has an entry that is not a host: {entry!r}. "
            "Write host, host:port, *.domain or https://host, separated by commas."
        )
    host = match["host"]
    if match["wildcard"]:
        return match["scheme"], "*." + _normal_host(host[2:]), port
    return match["scheme"], _normal_host(host), port


def allowed_endpoints() -> list[str]:
    """The entries in force: ACCUKNOX_ALLOWED_ENDPOINTS when set, else the default. Empty: any host."""
    raw = os.environ.get(ENV_VAR, "")
    if not raw.strip():
        return [entry for entry in DEFAULT_ALLOWED_ENDPOINTS if entry.strip()]
    entries = [part.strip() for part in raw.split(",") if part.strip()]
    if not entries:
        raise EndpointNotAllowed(f"{ENV_VAR} is set but lists no host.")
    return entries


def _matches(entry, scheme: str, host: str, port: int) -> bool:
    entry_scheme, entry_host, entry_port = entry
    if entry_scheme not in (None, scheme) or entry_port not in (None, port):
        return False
    if entry_host.startswith("*."):
        return host.endswith(entry_host[1:])
    return host == entry_host


def check_endpoint_allowed(endpoint) -> None:
    """Raise EndpointNotAllowed unless the endpoint's host is allowed. Does nothing without a list or an endpoint.

    The endpoint is read as requests reads it (with urllib3's parser), and as every Control Panel request
    builds it: https:// is assumed when it does not start with http:// or https://.
    """
    if not endpoint:
        return
    entries = allowed_endpoints()
    if not entries:
        return
    parsed = [_parse_entry(entry) for entry in entries]
    url = endpoint if endpoint.startswith(("http://", "https://")) else f"https://{endpoint}"
    try:
        if _UNSAFE.search(url):
            raise ValueError("unsafe character")
        parts = parse_url(url)
        host = _normal_host(parts.host or "")
        if not host or not host.isascii():
            raise ValueError("no host")
    except (LocationParseError, ValueError):
        raise EndpointNotAllowed(
            f"The endpoint {endpoint!r} has no host name the CLI can check, so nothing is sent to it."
        ) from None
    port = parts.port or _DEFAULT_PORTS[parts.scheme]
    if not any(_matches(entry, parts.scheme, host, port) for entry in parsed):
        shown = (f"[{host}]" if ":" in host else host) + (f":{parts.port}" if parts.port else "")
        raise EndpointNotAllowed(
            f"{parts.scheme}://{shown} is not an allowed endpoint (allowed: {', '.join(entries)}), "
            f"so nothing is sent to it. Set {ENV_VAR} to change the list."
        )


def check_redirect(response, *args, **kwargs):
    """A requests response hook that refuses to follow a redirect to a host that is not allowed.

    requests follows redirects to any host, and on a 307 or 308 it sends the request body there again.
    """
    if response.is_redirect:
        target = urljoin(response.url, response.headers["location"])
        scheme, _, rest = target.partition(":")
        if scheme.lower() in _DEFAULT_PORTS:  # requests follows "HTTPS://..." too
            target = f"{scheme.lower()}:{rest}"
        try:
            check_endpoint_allowed(target)
        except EndpointNotAllowed as exc:
            raise EndpointNotAllowed(f"The server redirected the request. {exc}") from None
    return response
