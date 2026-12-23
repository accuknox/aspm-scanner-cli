"""Bearer-token login and safe-mode spec filtering for the ZAP API scan."""

import base64
import json
import os
import re
import time
from urllib.parse import urljoin, urlparse

import requests
import yaml

from .base_module import ModuleException, StatusCode

# Operations an active scan must not fire at a live API.
UNSAFE_METHODS = ("delete", "patch", "put")
TOKEN_KEYS = ("access_token", "accessToken", "token", "jwt", "id_token", "bearer_token")

# Slow rules that add little on an API (web-server, XSS, DB-specific SQLi); they run in id order and would starve the injection rules.
DEFAULT_SKIP_RULES = (
    40008,
    20015,
    20017,
    20018,
    10048,
    40009,
    20019,
    7,
    40012,
    40014,
    40016,
    40017,
    40026,
    40019,
    40020,
    40021,
    40022,
    40027,
)


def skipped_rule_ids():
    """DAST_API_SKIP_RULES: unset = defaults, 'none' = skip nothing, else a comma-separated list of rule ids."""
    raw = os.environ.get("DAST_API_SKIP_RULES")
    if raw is None or not raw.strip():
        return list(DEFAULT_SKIP_RULES)
    if raw.strip().lower() == "none":
        return []
    return [int(part) for part in raw.split(",") if part.strip()]


USER_KEYS = ("username", "email", "login", "user", "user_name", "userName", "email_address")
PASSWORD_KEYS = ("password", "pass", "passwd", "pwd")
MAX_LOGIN_ATTEMPTS = 3  # a few wrong guesses at the field name must not lock a real account
HTTP_METHODS = ("get", "post", "put", "patch", "delete", "head", "options")
LOGIN_PATH = re.compile(r"/(log[-_]?in|sign[-_]?in|authenticate|auth|token|sessions?)/?$", re.I)
SCHEME_WORDS = {
    "bearer": "a bearer token", "basic": "HTTP Basic", "apikey_header": "an API key header",  # pragma: allowlist secret
    "apikey_other": "an API key in the query string or a cookie", "oauth_password": "the OAuth2 password flow",  # pragma: allowlist secret
    "oauth_other": "an OAuth2 flow that needs a browser or a client secret", "other": "OpenID Connect or client certificates",
}  # fmt: skip


class AuthToken(str):
    """A credential and how to send it: `<header>: <scheme> <value>` (scheme "" sends the value as it is).

    refreshable is False for credentials that never expire (Basic, API key): there is no login to repeat.
    """

    def __new__(cls, value, scheme="Bearer", header="Authorization", refreshable=True):
        obj = super().__new__(cls, value)
        obj.scheme, obj.header, obj.refreshable = scheme, header, refreshable
        return obj

    @property
    def header_value(self):
        return f"{self.scheme} {self}".strip()


def auth_header(token):
    """(header name, header value) to send for a credential; a plain string is a bearer token."""
    if isinstance(token, AuthToken):
        return token.header, token.header_value
    return "Authorization", f"Bearer {token}"


def spec_security(spec):
    """{scheme name: definition} of the security schemes the operations use. Empty when the spec declares none."""
    defs = (spec.get("components") or {}).get("securitySchemes") or spec.get("securityDefinitions") or {}
    used = set()

    def add(requirements):
        for requirement in requirements or []:
            if isinstance(requirement, dict):
                used.update(requirement)

    add(spec.get("security"))
    for item in (spec.get("paths") or {}).values():
        for method in HTTP_METHODS:
            if isinstance(item, dict) and isinstance(item.get(method), dict):
                add(item[method].get("security"))
    return {name: d for name, d in defs.items() if name in used and isinstance(d, dict)}


def _scheme_kind(definition):
    kind = (definition.get("type") or "").lower()
    if kind == "http":
        return {"bearer": "bearer", "basic": "basic"}.get((definition.get("scheme") or "").lower(), "other")
    if kind == "basic":  # Swagger 2
        return "basic"
    if kind == "apikey":
        return "apikey_header" if (definition.get("in") or "").lower() == "header" else "apikey_other"
    if kind == "oauth2":
        has_password = (
            "password" in (definition.get("flows") or {}) or definition.get("flow") == "password"
        )  # pragma: allowlist secret
        return "oauth_password" if has_password else "oauth_other"
    return "other"


def choose_auth(spec, target_url, explicit_login_url=None, token_only=False):
    """How the scan signs in, from the spec alone (the user only gives a username and a password).

    mode "login": POST the credentials to `login_url` (an explicit URL, else the OAuth2 password flow's token URL, else a
    login-like POST operation in the spec, else <target>/login); mode "basic": HTTP Basic from the same credentials;
    mode "token": no username was given, so the password field is a ready-made token or API key (sent in the spec's
    `Authorization` / API-key header, nothing to log in to).
    """
    base = (target_url or "").rstrip("/")
    schemes = spec_security(spec or {})
    kinds = {name: _scheme_kind(d) for name, d in schemes.items()}
    plan = {"mode": "login", "login_url": explicit_login_url, "grant": False, "header": None, "kinds": kinds}
    if token_only:
        names = [d.get("name") for n, d in schemes.items() if kinds[n] == "apikey_header" and d.get("name")]
        header = "Authorization" if not names or any(n.lower() == "authorization" for n in names) else names[0]
        return {**plan, "mode": "token", "header": header}
    if explicit_login_url:
        return plan
    for name, kind in kinds.items():
        flow = (schemes[name].get("flows") or {}).get("password") or schemes[name]
        token_url = urljoin(base + "/", flow["tokenUrl"]) if kind == "oauth_password" and flow.get("tokenUrl") else None
        # shortcut: only the target host; a spec must not send the password to another host (or an internal one), widen with a check_public_domain-style guard
        if token_url and urlparse(token_url).netloc == urlparse(base).netloc:
            return {**plan, "login_url": token_url, "grant": True}
    candidates = [
        path for path, item in ((spec or {}).get("paths") or {}).items()
        if isinstance(item, dict) and isinstance(item.get("post"), dict) and LOGIN_PATH.search(path)
        and login_body_keys(spec, base + path)[:2] != (None, None)
    ]  # fmt: skip
    if candidates:
        return {**plan, "login_url": base + ("/login" if "/login" in candidates else candidates[0])}
    if "basic" in kinds.values():
        return {**plan, "mode": "basic"}
    return {**plan, "login_url": base + "/login"}  # an account password is never sent as an API key


def auth_warnings(plan, sso_found=False):
    """[WARN] lines for security schemes the operations use but the scan cannot sign in with."""
    covered = {
        "login": ("bearer", "oauth_password"), "basic": ("basic",), "apikey": ("apikey_header",), "token": ("bearer", "apikey_header"),
    }[plan["mode"]]  # fmt: skip
    skipped = ("oauth_other", "apikey_other") if sso_found else ()  # the browser (SSO) login covers those
    missing = sorted({SCHEME_WORDS[k] for k in plan["kinds"].values() if k not in covered and k not in skipped})
    if not missing:
        return []
    return [
        f"[WARN] The spec also uses {', '.join(missing)}, which the scan cannot sign in with; "
        "operations that need it are scanned without it",
    ]


def login_body_keys(spec, login_url):
    """(user key, password key, form encoded) the spec's login request body declares for `login_url`, or (None, None, False)."""
    path = urlparse(login_url).path.rstrip("/")
    schemas = ((spec or {}).get("components") or {}).get("schemas") or {}
    for spec_path, item in ((spec or {}).get("paths") or {}).items():
        op = item.get("post") if isinstance(item, dict) else None
        if not isinstance(op, dict) or not spec_path.rstrip("/") or not path.endswith(spec_path.rstrip("/")):
            continue
        sources = []
        for content_type, content in ((op.get("requestBody") or {}).get("content") or {}).items():
            schema = (content or {}).get("schema") or {}
            if "$ref" in schema:
                schema = schemas.get(schema["$ref"].rsplit("/", 1)[-1]) or {}
            sources.append((set(schema.get("properties") or {}), "x-www-form-urlencoded" in content_type))
        form_fields = {
            p.get("name") for p in op.get("parameters") or [] if isinstance(p, dict) and p.get("in") == "formData"
        }
        if form_fields:  # Swagger 2
            sources.append((form_fields, True))
        for names, form in sources:
            props = {name.lower(): name for name in names}
            user = next((props[k.lower()] for k in USER_KEYS if k.lower() in props), None)
            pwd = next((props[k.lower()] for k in PASSWORD_KEYS if k.lower() in props), None)
            if user or pwd:
                return user, pwd, form
    return None, None, False


def static_auth(plan, username, password):
    """Basic or ready-made token / API-key credentials: nothing to log in to and nothing that refreshes."""
    if plan["mode"] == "token":
        match = re.match(
            r"(?i)^(bearer|basic|token|jwt)\s+(.+)$",
            password.strip(),
        )  # a prefix typed with the token is kept
        if match:
            return AuthToken(match.group(2), match.group(1), plan["header"], False)
        scheme = "Bearer" if plan["header"].lower() == "authorization" else ""
        return AuthToken(password.strip(), scheme, plan["header"], False)
    return AuthToken(base64.b64encode(f"{username}:{password}".encode()).decode(), "Basic", "Authorization", False)


def fetch_bearer_token(login_url, username, password, token_field=None, username_field=None, spec=None, grant=False):
    """Log in with username/password and return the credential as an AuthToken. Errors never echo credentials or the response.

    Nothing but the username and password has to be configured: the field names and the body format (JSON or form) come from
    the spec's login request body, else the usual ones are tried (an e-mail address first tries "email"), at most
    MAX_LOGIN_ATTEMPTS times. `grant` is the OAuth2 password flow (form body with grant_type=password). The token is the
    response's token-like field; a field called "Authorization" is sent as the raw header value. username_field / token_field
    only override that detection.
    """
    spec_user, spec_password, spec_form = login_body_keys(spec, login_url)
    if grant:
        user_keys, password_key, first = ["username"], "password", "form"
    else:
        guesses = ("email", "username", "login") if "@" in str(username) else USER_KEYS
        user_keys = [k for k in dict.fromkeys([username_field, spec_user, *guesses]) if k][:MAX_LOGIN_ATTEMPTS]
        password_key, first = spec_password or "password", "form" if spec_form else "json"
    queue, sent, resp = [(k, first) for k in user_keys], 0, None
    while queue and sent < MAX_LOGIN_ATTEMPTS:
        user_key, encoding = queue.pop(0)
        fields = {user_key: username, password_key: password, **({"grant_type": "password"} if grant else {})}
        try:
            resp = requests.post(
                login_url,
                **({"data": fields} if encoding == "form" else {"json": fields}),
                timeout=30,
                allow_redirects=False,
            )  # a redirect would re-send the password elsewhere
        except requests.RequestException as e:
            raise ModuleException(
                f"<error>API login request failed ({type(e).__name__})</error>",
                StatusCode.FIELD_VALUE_ERROR,
            )
        sent += 1
        other = "json" if encoding == "form" else "form"
        if resp.status_code == 415 and not grant and (user_key, other) not in queue:
            queue.insert(0, (user_key, other))  # the API wants the other body format
            continue
        if resp.status_code not in (400, 401, 415, 422) or user_key == spec_user:
            break  # accepted, or rejected for another reason, or the spec named the field so more guesses will not help
    if resp is None or not 200 <= resp.status_code < 300:  # a session or token endpoint may answer 201
        raise ModuleException(
            f"<error>API login was rejected (HTTP {getattr(resp, 'status_code', '?')}); "
            "check the username, password and login URL</error>",
            StatusCode.FIELD_VALUE_ERROR,
        )
    try:
        data = resp.json()
    except ValueError:
        data = resp.text.strip() if isinstance(getattr(resp, "text", None), str) else ""
    token, field = _find_token(data, (token_field, *TOKEN_KEYS))
    if token:
        scheme = "Bearer"
        if field and field.lower() == "authorization":
            match = re.match(r"(?i)^(bearer|basic|token|jwt)\s+(.+)$", token)
            scheme, token = (match.group(1), match.group(2)) if match else ("", token)
        return AuthToken(token, scheme)
    raise ModuleException(
        f"<error>API login succeeded (HTTP {resp.status_code}) but the response has no token (check the username and password; response: "
        f"{_describe(data)})</error>",
        StatusCode.FIELD_VALUE_ERROR,
    )


_JWT_LIKE = re.compile(r"^eyJ[\w-]+\.[\w-]+\.[\w-]*$")


def _find_token(data, keys, depth=0):
    """(token, name of the field it came from) in a login response, or (None, None)."""
    # a bare JWT body ("eyJ..." as a JSON string or plain text)
    if depth == 0 and isinstance(data, str) and data.count(".") == 2 and " " not in data:
        return data.strip('"'), None
    if not isinstance(data, dict):
        return None, None
    if depth == 0:
        found = _known_token(data, keys[:1])  # the field the user named wins at any depth
        if found[0]:
            return found
    for key in keys:  # the known names first, then any other token-like field, then any JWT-looking value
        token = data.get(key) if key else None
        if isinstance(token, str) and token:
            return token, key
    for name, value in data.items():
        if not (isinstance(value, str) and value):
            continue
        if re.search(r"token|jwt|^authorization$", name, re.I) and not re.search(r"refresh|type|expire|csrf|xsrf|device|push", name, re.I):
            return value, name
    for name, value in data.items():
        if isinstance(value, str) and _JWT_LIKE.match(value):
            return value, name
    if depth < 2:
        for value in data.values():
            token, field = _find_token(value, keys, depth + 1) if isinstance(value, dict) else (None, None)
            if token:
                return token, field
    return None, None


def _known_token(data, names, depth=0):
    for name in names:
        if name and isinstance(data.get(name), str) and data[name]:
            return data[name], name
    for value in data.values():
        found = _known_token(value, names, depth + 1) if depth < 2 and isinstance(value, dict) else (None, None)
        if found[0]:
            return found
    return None, None


def _describe(data):
    """Shape of the response for the error message: key names only, never values."""
    if isinstance(data, dict):
        nested = {k: sorted(v) for k, v in data.items() if isinstance(v, dict)}
        return f"JSON object with keys {sorted(data)}" + (f", nested keys {nested}" if nested else "")
    return f"{type(data).__name__} of {len(data) if hasattr(data, '__len__') else 0} chars/items"


def resolve_login_url(authentication, login_url, target_url):
    """Login endpoint when the scan is authenticated, else None.

    `authentication` is the collector's no_auth/auth choice. Collectors saved before the field existed pass it empty (or not at
    all); for them only an explicit login URL enables auth.
    """
    if authentication == "auth":
        return login_url or f"{(target_url or '').rstrip('/')}/login"
    if authentication in (None, ""):
        return login_url or None
    return None


def detect_okta_login(spec):
    """{prefix, login_path, check_path} when the spec has a browser SSO login, else None.

    The login is a public `GET <prefix>/oauth2/<idp>/login`; `check_path` is a parameterless protected GET under the same
    prefix, used to tell whether the browser session still works.
    """
    paths = spec.get("paths") or {}
    for path, item in paths.items():
        match = re.fullmatch(r"(/[^{}]+?)/oauth2/[^/{}]+/login", path)
        if not match or "get" not in item or item["get"].get("security"):
            continue
        prefix = match.group(1)
        for other, op in paths.items():
            if (
                other.startswith(f"{prefix}/")
                and "{" not in other
                and "/oauth2/" not in other
                and "get" in op
                and op["get"].get("security")
            ):
                return {"prefix": prefix, "login_path": path, "check_path": other}
    return None


def replacer_job(token, url_regex=None):
    """ZAP automation job adding the bearer header to every request, spec import included.

    `url_regex` limits the header to matching URLs (used to keep it off the part of the API that has its own login).
    """
    return {
        "type": "replacer",
        "name": "api-bearer-auth",
        "parameters": {"deleteAllRules": True},
        "rules": [
            {
                "description": "api auth",
                "matchType": "req_header",
                "matchString": auth_header(token)[0],
                "matchRegex": False,
                "replacementString": auth_header(token)[1],
                **({"url": url_regex} if url_regex else {}),
            },
        ],
    }


def bearer_url_regex(target_url, prefix):
    """URLs that get the bearer header when `prefix` has its own login: the API's own host, except the prefix.

    Limiting it to the API host also keeps the token away from the SSO provider the browser login passes through.
    """
    return f"^{re.escape(target_url.rstrip('/'))}(?=[/?#]|$)(?!{re.escape(prefix)}/).*"  # not api.example.com.other.io


def strip_unsafe_operations(spec):
    """Drop DELETE/PATCH/PUT operations from an OpenAPI dict. Returns the number removed."""
    removed = 0
    for item in (spec.get("paths") or {}).values():
        if not isinstance(item, dict):
            continue
        for method in UNSAFE_METHODS:
            if item.pop(method, None) is not None:
                removed += 1
    return removed


# A POST/DELETE whose last path segment says it wipes or restores data. Not `/password/reset` and the like.
RESET_PATH = re.compile(
    r"/(reset|wipe|purge|truncate|factory[-_]?reset|clear|sessions?/(new|reset))([-_][\w-]+)?/?$",
    re.I,
)
END_SESSION_PATH = re.compile(r"/sessions?/?$", re.I)  # only its DELETE: a POST /session is often the login
NOT_DATA_RESET = re.compile(r"pass|pwd|credential|otp|mfa|2fa|token|email|account", re.I)


def reset_paths(spec):
    """Spec paths that restore, wipe or replace the API's data (`/demo/reset`, `DELETE /session`, `/session/new`). Calling one
    during the scan, as the spec import and the active scan both do, throws away the records the scan made or read ids from,
    so their {id} routes only answer 404."""
    return sorted(
        path
        for path, item in (spec.get("paths") or {}).items()
        if isinstance(item, dict)
        and not NOT_DATA_RESET.search(path)
        and (
            (RESET_PATH.search(path) and ("post" in item or "delete" in item))
            or (END_SESSION_PATH.search(path) and "delete" in item)
        )
    )


def strip_reset_operations(spec):
    """Remove the paths of `reset_paths` from an OpenAPI dict (of `/session` only its DELETE). Returns them."""
    paths = reset_paths(spec)
    for path in paths:
        if RESET_PATH.search(path):
            del spec["paths"][path]
        else:
            spec["paths"][path].pop("delete", None)
    return paths


class _SpecLoader(yaml.SafeLoader):
    """Only true/false are booleans: an unquoted on, off, yes or no in a spec is a value of the API, such as an enum."""


_BOOL = "tag:yaml.org,2002:bool"
_SpecLoader.yaml_implicit_resolvers = {
    first: [(tag, regex) for tag, regex in resolvers if tag != _BOOL]
    for first, resolvers in yaml.SafeLoader.yaml_implicit_resolvers.items()
}
_SpecLoader.add_implicit_resolver(_BOOL, re.compile(r"^(?:true|True|TRUE|false|False|FALSE)$"), list("tTfF"))


def load_spec(source):
    """Read an OpenAPI spec (JSON or YAML) from a URL or a local path."""
    if source.startswith(("http://", "https://")):
        resp = requests.get(source, timeout=30)
        resp.raise_for_status()
        text = resp.text
    else:
        with open(source, encoding="utf-8") as f:
            text = f.read()
    try:
        spec = json.loads(text)  # YAML does not allow the tabs that JSON files are often indented with
    except ValueError:
        try:
            spec = yaml.load(text, Loader=_SpecLoader)  # noqa: S506 - a SafeLoader
        except yaml.YAMLError:
            spec = None
    if not isinstance(spec, dict) or not spec.get("paths"):
        # a site's web page (HTTP 200 for any URL) is the usual cause
        raise ModuleException(
            "<error>The OpenAPI spec could not be read: the address did not return an OpenAPI/Swagger document with paths</error>",
            StatusCode.FIELD_VALUE_ERROR,
        )
    return spec


# Without an example ZAP sends ".*" for a uuid parameter and the API answers 422 before reaching the handler.
EXAMPLE_UUID = "3f2b8c1e-5d4a-4e7b-9a60-1c2d3e4f5a6b"


UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")


FORMAT_EXAMPLES = {
    "email": "user@example.com", "date-time": "2024-01-01T00:00:00Z", "date": "2024-01-01", "uri": "https://example.com",
    "url": "https://example.com", "hostname": "example.com", "ipv4": "192.0.2.1", "password": "Passw0rd!",  # pragma: allowlist secret
}  # fmt: skip


def _example_value(node):
    """A value the API's own validation accepts, for schemas that constrain it (enum, default, format, minimum)."""
    if isinstance(node.get("enum"), list) and node["enum"]:
        return node["enum"][0]
    if isinstance(node.get("default"), (str, int, float, bool)):
        return node["default"]
    if node.get("type") == "string":
        return FORMAT_EXAMPLES.get(node.get("format"))
    if node.get("type") in ("integer", "number") and isinstance(node.get("minimum"), (int, float)):
        return node["minimum"]
    return None


def path_param_id(known, path, name):
    """A real id for path parameter `name` of `path`. A generic `id`/`uuid`/`guid` takes the id of the resource just before it
    (`/orders/{id}` gets an order id, not whichever `id` was seen first), else the first id seen under that field name.
    """
    name = (name or "").lower()
    at = path.lower().find("{" + name + "}")
    noun = (
        resource_noun(path[:at]) if name in ("id", "uuid", "guid") and at >= 0 else ""
    )  # the segment before THIS parameter
    return ((known.get(noun + name) if noun else None) or known.get(name) or [None])[0]


def fill_uuid_examples(spec, known=None):
    """Give every uuid-format value (parameters and request/response body fields) without an example a well-formed one.

    Other schemas that constrain their value (enum, default, format such as email or date, a minimum) get a valid one too.

    `known` maps a lower-cased field name to real ids seen in API responses (see harvest_ids); a field with a match gets a
    real id, the others the fixed placeholder. Returns how many were filled.
    """
    known = known or {}

    def pick(name):
        return (known.get((name or "").lower()) or [EXAMPLE_UUID])[0]

    def walk(node, name=None, has_example=False):
        if isinstance(node, list):
            return sum(walk(child) for child in node)
        if not isinstance(node, dict):
            return 0
        filled = 0
        if "example" not in node and not has_example:
            value = pick(name) if node.get("format") == "uuid" else _example_value(node)
            if value is not None:
                node["example"] = value
                filled = 1
        total = filled
        for key, child in node.items():
            if key in ("example", "examples", "default", "enum"):
                continue  # values of the API, not schemas: an "example" added inside one is sent as a field
            if key == "schema":
                # a parameter's own "example" sits next to its schema, not inside it
                total += walk(child, name=node.get("name"), has_example="example" in node)
            elif key == "properties" and isinstance(child, dict):
                total += sum(walk(prop, name=prop_name) for prop_name, prop in child.items())
            else:
                total += walk(child, name=name if key in ("anyOf", "oneOf", "allOf", "items") else None)
        return total

    for path, item in (spec.get("paths") or {}).items():
        if not isinstance(item, dict):
            continue
        for holder in [item] + [op for op in item.values() if isinstance(op, dict)]:
            for param in holder.get("parameters") or []:
                if (
                    isinstance(param, dict)
                    and param.get("in") == "path"
                    and "example" not in param
                    and (param.get("schema") or {}).get("format") == "uuid"
                ):
                    value = path_param_id(known, path, param.get("name"))
                    if value:
                        param["example"] = value
    return walk(spec)


def resource_noun(path):
    """'customer' for '/v2/customers': the singular of the last literal path segment ('' when there is none)."""
    parts = [p for p in path.split("/") if p and not p.startswith("{")]
    word = parts[-1].lower() if parts else ""
    return word[:-3] + "y" if word.endswith("ies") else word[:-1] if word.endswith("s") else word


def _collect_uuids(node, found, key="", noun=""):
    """Collect uuid values by field name. A plain `uuid`/`id` field of a `customers` response is also kept as `customeruuid`,
    `customerid` and `customerguid`, which is what the spec's path parameters are usually called."""
    if isinstance(node, dict):
        for k, v in node.items():
            _collect_uuids(v, found, k, noun)
    elif isinstance(node, list):
        for v in node:
            _collect_uuids(v, found, key, noun)
    elif isinstance(node, str) and UUID_RE.match(node) and key:
        names = [key.lower()]
        if noun and key.lower() in ("uuid", "id", "guid"):
            names += [
                noun + suffix for suffix in ("uuid", "id", "guid")
            ]  # a parameter may be called projectUUID or project_id
        for name in names:
            bucket = found.setdefault(name, [])
            if node not in bucket and len(bucket) < 20:
                bucket.append(node)


def harvest_url(path, item, base_url, found):
    """(url, query) for a GET of `path` whose path/required parameters are all known, else None."""
    op = item.get("get") if isinstance(item, dict) else None
    if not isinstance(op, dict) or re.search(r"log[-_]?out|sign[-_]?out", path, re.I):
        return None  # a logout call would end the session
    url, query = base_url.rstrip("/") + path, {}
    for param in list(item.get("parameters") or []) + list(op.get("parameters") or []):
        if not isinstance(param, dict) or "name" not in param:
            return None  # a $ref; skip rather than guess
        if param.get("in") == "path" or param.get("required"):
            value = path_param_id(found, path, param["name"])
            if value is None:
                return None
            if param.get("in") == "path":
                url = url.replace("{" + param["name"] + "}", value)
            else:
                query[param["name"]] = value
    return url, query


def harvest_ids(spec, base_url, token=None, max_calls=40, pause=0.3, rounds=2):
    """Call the spec's GET operations that need no (or already-known) ids and collect the uuids in their responses.

    Read-only on purpose: nothing but GET is ever sent, whatever the safe-mode setting. Returns {lower-cased field: [uuids]}.
    A failed call is ignored, so this can only add information.
    """
    found, done, calls = {}, set(), 0
    headers = dict([auth_header(token)]) if token else {}
    for _ in range(rounds):
        for path, item in (spec.get("paths") or {}).items():
            if path in done or calls >= max_calls or not isinstance(item, dict):
                continue
            target = harvest_url(path, item, base_url, found)
            if target is None:
                continue
            url, query = target
            done.add(path)
            calls += 1
            try:
                resp = requests.get(
                    url,
                    params=query,
                    headers=headers,
                    timeout=15,
                    allow_redirects=False,
                )  # headers hold the credential
                if resp.status_code == 200:
                    _collect_uuids(resp.json(), found, noun=resource_noun(path))
            except (requests.RequestException, ValueError):
                pass
            time.sleep(pause)
    return found


def _strip_repeat(path):
    """`/api/v1/api/v1/x` -> `/x` (a leading run of segments written twice), else None."""
    segs = [s for s in path.split("/") if s]
    for k in range(1, len(segs) // 2 + 1):
        if segs[:k] == segs[k : 2 * k]:
            return "/" + "/".join(segs[k:])
    return None


def fix_path_prefix(spec, base_url, token=None, min_probes=3, max_probes=6, pause=0.3, in_scope=None):
    """Probe the spec's routes; when every one answers 404, try the usual prefix mistakes and keep the one the API answers.

    Returns (spec or None, message or None): the spec with its paths rewritten when a fix made routes answer, and a [WARN] line
    when something was changed or when nothing could be fixed. Only parameterless GETs are sent. Nothing changes unless the
    probe proves the change helps, and nothing outside `in_scope` is requested; with fewer than `min_probes` routes, or when the host does not answer, it does nothing.
    shortcut: a gateway that answers 401 for unknown routes hides the problem; upgrade by comparing against a random path.
    """
    base = base_url.rstrip("/")
    base_path = urlparse(base).path.rstrip("/")
    paths = spec.get("paths") or {}
    candidates = [p for p, item in paths.items() if isinstance(item, dict) and harvest_url(p, item, base, {})]
    candidates = [p for p in candidates if not in_scope or in_scope(p)]
    if len(candidates) < min_probes:
        return None, None
    sample = candidates[:: max(1, len(candidates) // max_probes)][:max_probes]
    headers = dict([auth_header(token)]) if token else {}
    unreachable = []

    def alive(transform):
        count = 0
        for path in sample:
            new = transform(path)
            if new is None or (in_scope and not in_scope(new)):
                continue
            try:
                count += requests.get(base + new, headers=headers, timeout=15, allow_redirects=False).status_code != 404
            except requests.RequestException:
                unreachable.append(path)
            time.sleep(pause)
        return count

    if alive(lambda p: p) or unreachable:
        return None, None  # routes answer (or the host does not): nothing to judge
    fixes = (
        ("a leading path segment written twice", _strip_repeat),
        (
            "the target URL's own path",
            lambda p: p[len(base_path) :] if base_path and p.startswith(base_path + "/") else None,
        ),
    )
    for name, transform in fixes:
        if alive(transform) and not unreachable:
            fixed = {}
            for path, item in paths.items():
                new = transform(path)
                fixed[path if new is None or new in paths else new] = item
            spec["paths"] = fixed
            return (
                spec,
                f"[WARN] Every route in the spec answered 404; removed {name} from the spec's paths and the API answers",
            )
    return (
        None,
        "[WARN] Every route probed from the spec answered 404; the spec's paths probably do not match the API, check the spec and the target URL",
    )


def token_refresh_delay(token, now=None):
    """Seconds until the bearer token should be replaced.

    The login response says nothing about lifetime, so read `exp` from the token when it is a JWT and refresh a little before
    it. An opaque token has no readable expiry: refresh every DAST_API_TOKEN_REFRESH_MINS (default 15). That variable also
    overrides the JWT reading.
    """
    if getattr(token, "refreshable", True) is False:
        return 10.0**9  # Basic and API keys never expire
    override = os.environ.get("DAST_API_TOKEN_REFRESH_MINS")
    if override:
        return float(override) * 60
    try:
        payload = token.split(".")[1]
        exp = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))["exp"]
        ttl = float(exp) - (now if now is not None else time.time())
    except (IndexError, ValueError, KeyError, TypeError):
        return 15 * 60.0
    return max(10.0, ttl - min(300.0, max(15.0, ttl * 0.15)))


def operation_codes(spec, seen, base_path=""):
    """(operations, {(METHOD, path): statuses in the order they came}) of a spec; `seen` is [(METHOD, path, status)]."""
    ops = []
    for path, item in (spec.get("paths") or {}).items():
        if isinstance(item, dict):
            rx = re.compile("^" + re.escape(base_path) + re.sub(r"\\\{[^/]+?\\\}", "[^/]+", re.escape(path)) + "/?$")
            ops += [
                (method.upper(), path, rx) for method in item if method in ("get", "post", "put", "patch", "delete")
            ]
    ops.sort(key=lambda op: op[1].count("{"))  # a literal path wins over a templated one
    codes = {}
    for method, request_path, status in seen:
        for op_method, path, rx in ops:
            if op_method == method and rx.match(request_path):
                codes.setdefault((method, path), {})[status] = True
                break
    return ops, codes


def refused_operations(spec, seen, base_path=""):
    """(refused, answered 2xx, requested, refused with 401): the operations that need a sign-in, or all when the spec does not
    say which do. 401 means the credential itself was refused; 403 can be a valid user who may not use that operation."""
    _, codes = operation_codes(spec, seen, base_path)
    protected = {
        op: statuses for op, statuses in codes.items()
        if spec["paths"][op[1]][op[0].lower()].get("security", spec.get("security"))
    }  # fmt: skip
    codes = protected or codes
    accepted = [any(200 <= s < 300 for s in statuses) for statuses in codes.values()]
    # the first request is the well-formed one; the attacks after it can get any answer
    first = [0 if ok else next(iter(statuses)) for statuses, ok in zip(codes.values(), accepted)]
    return sum(s in (401, 403) for s in first), sum(accepted), len(codes), first.count(401)


def coverage_lines(spec, seen, base_path="", max_listed=60):
    """Summarise which spec operations ZAP reached. `seen` is [(METHOD, path, status)]; paths are printed as in the spec."""
    ops, codes = operation_codes(spec, seen, base_path)
    reached = [op for op in codes if any(200 <= s < 300 for s in codes[op])]
    failed = sorted(op for op in codes if op not in reached)
    missing = sorted((m, p) for m, p, _ in ops if (m, p) not in codes)
    lines = [
        f"[COVERAGE] {len(reached)}/{len(ops)} operations answered 2xx; {len(failed)} only 4xx/5xx; "
        f"{len(missing)} not requested (first {len(seen)} requests)",
    ]
    lines += [f"[COVERAGE] {sorted(codes[op])} {op[0]} {op[1]}" for op in failed[:max_listed]]
    lines += [f"[COVERAGE] not requested {m} {p}" for m, p in missing[:max_listed]]
    return lines


def collapse_nullable(node):
    """Turn `anyOf/oneOf: [<type>, {"type": "null"}]` (Pydantic/FastAPI's "optional") into the plain <type>.

    ZAP cannot choose a value from that union and sends one the API rejects (HTTP 422) before the real code runs, which hides
    findings on every optional parameter. Members that are $refs are left alone. Returns how many unions were collapsed.
    """
    count = 0
    if isinstance(node, dict):
        for key in ("anyOf", "oneOf"):
            members = node.get(key)
            if isinstance(members, list) and len(members) == 2:
                plain = [m for m in members if isinstance(m, dict) and m.get("type") != "null"]
                if (
                    len(plain) == 1
                    and "$ref" not in plain[0]
                    and any(isinstance(m, dict) and m.get("type") == "null" for m in members)
                ):
                    del node[key]
                    node.update({k: v for k, v in plain[0].items() if k not in node})
                    count += 1
        for child in list(node.values()):
            count += collapse_nullable(child)
    elif isinstance(node, list):
        for child in node:
            count += collapse_nullable(child)
    return count


def scope_spec(spec, in_scope):
    """Drop the paths that the Include/Exclude Path settings leave out, so they are never requested, scanned or reported.

    Returns how many were dropped. When nothing would be left (the settings do not match the spec's paths) the spec stays as it is.
    """
    paths = spec.get("paths") or {}
    gone = [p for p in paths if not in_scope(p)]
    if gone and len(gone) == len(paths):
        print(
            "[WARN] Include/Exclude Path would leave no operation of the spec to scan; ignoring them for the spec (they still limit the scan itself)",
        )
        return 0
    for p in gone:
        del paths[p]
    return len(gone)


def write_safe_spec(source, out_path, known=None, in_scope=None):
    """Write a prepared copy of the spec (uuid examples filled, DELETE/PATCH/PUT removed).

    in_scope(path) keeps only the paths the Include/Exclude Path settings allow. Returns how many unsafe operations were removed.
    """
    spec = load_spec(source)
    removed = strip_unsafe_operations(spec)
    if in_scope:
        scope_spec(spec, in_scope)
    strip_reset_operations(spec)
    collapse_nullable(spec)
    fill_uuid_examples(spec, known)
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(spec, f, default=str)
    return removed


_COOKIE_HEADER = re.compile(r"((?:Set-)?Cookie:[ \t]*)([^\\\"]+)", re.I)
_COOKIE_ATTRS = {"path", "domain", "expires", "max-age", "samesite", "version"}
_OAUTH_PARAM = re.compile(r"([?&](?:code|state|session_state|id_token|access_token|refresh_token)=)[^&\s\\\"#]+", re.I)
_JWT = re.compile(r"eyJ[\w-]{10,}\.[\w-]+(?:\.[\w-]*)?")


def _redact_cookie_values(match):
    """Keep cookie names and attributes (Path, Secure, ...), drop the values: they are session secrets."""

    def pair(m):
        return m.group(0) if m.group(1).strip().lower() in _COOKIE_ATTRS else f"{m.group(1)}=[REDACTED]"

    return match.group(1) + re.sub(r"([^=;\s]+)=[^;]*", pair, match.group(2))


def redact_sso_secrets(path):
    """Remove what a browser (SSO) login leaves in a report: cookie values, one-time OAuth codes and JWT-like strings."""
    with open(path, encoding="utf-8") as f:
        text = f.read()
    cleaned = _JWT.sub("[REDACTED]", _OAUTH_PARAM.sub(r"\1[REDACTED]", _COOKIE_HEADER.sub(_redact_cookie_values, text)))
    if cleaned != text:
        with open(path, "w", encoding="utf-8") as f:
            f.write(cleaned)


def redact_token(path, token):
    """Remove the bearer token from a report so it is not stored with the findings."""
    with open(path, encoding="utf-8") as f:
        text = f.read()
    if token in text:
        with open(path, "w", encoding="utf-8") as f:
            f.write(text.replace(token, "[REDACTED]"))
