"""The Control Panel hosts the CLI may send its token and scan results to.

An entry is a host, ``*.example.com`` (any subdomain, not example.com itself) or an IP address. It can have
a port (``cspm.example.com:8443``: only that one) and a scheme (``https://cspm.example.com``: never http).
"""
import ipaddress
import re
from urllib.parse import urljoin

from urllib3.exceptions import LocationParseError
from urllib3.util import parse_url

# Empty: any host. A packaged build sets its own hosts here; nothing changes them at run time.
DEFAULT_ALLOWED_ENDPOINTS: tuple[str, ...] = ()

_ENTRY = re.compile(r"(?:(https?)://)?(\*(?:\.[\w-]+)*\.[a-z][\w-]*|[\w.-]+|\[[0-9a-f:.]+\])(?::(\d+))?/?", re.ASCII)


class EndpointNotAllowed(ValueError):
    """The endpoint's host is not allowed, or the allowed list cannot be read."""


def _normal_host(host: str) -> str:
    host = host.lower().rstrip(".").strip("[]")
    try:
        return ipaddress.ip_address(host).compressed
    except ValueError:
        return host


def _matches(entry: str, scheme: str, host: str, port: int) -> bool:
    match = _ENTRY.fullmatch(entry.lower())
    if not match:
        raise EndpointNotAllowed(f"DEFAULT_ALLOWED_ENDPOINTS has an entry that is not a host: {entry!r}.")
    entry_scheme, entry_host, entry_port = match.groups()
    if entry_scheme not in (None, scheme) or entry_port not in (None, str(port)):
        return False
    return host.endswith(entry_host[1:]) if entry_host.startswith("*") else host == _normal_host(entry_host)


def check_endpoint_allowed(url: str) -> None:
    """Raise EndpointNotAllowed unless the list is empty or has the URL's host."""
    if not DEFAULT_ALLOWED_ENDPOINTS:
        return
    try:
        parts = parse_url(url)  # the parser requests uses, so both see the same host
    except LocationParseError:
        parts = None
    # URL parsers disagree on backslashes, spaces and control characters, and no endpoint needs them.
    if not parts or not parts.host or re.search(r"[\\\s\x00-\x1f\x7f]", url):
        raise EndpointNotAllowed(f"The endpoint {url!r} has no host name the CLI can check, so nothing is sent to it.")
    target = parts.scheme, _normal_host(parts.host), parts.port or {"http": 80, "https": 443}.get(parts.scheme)
    if not any([_matches(entry, *target) for entry in DEFAULT_ALLOWED_ENDPOINTS]):  # a list: reads every entry
        raise EndpointNotAllowed(f"{parts.scheme}://{parts.netloc} is not an allowed endpoint "
                                 f"(allowed: {', '.join(DEFAULT_ALLOWED_ENDPOINTS)}), so nothing is sent to it.")


def check_redirect(response, *args, **kwargs):
    """A requests response hook. requests follows redirects to any host, and a 307 or 308 sends the body again."""
    if response.is_redirect:
        try:
            check_endpoint_allowed(urljoin(response.url, response.headers["location"]))
        except EndpointNotAllowed as exc:
            raise EndpointNotAllowed(f"The server redirected the request. {exc}") from None
