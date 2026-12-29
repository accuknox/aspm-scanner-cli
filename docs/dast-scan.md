# DAST Scan

`accuknox-aspm-scanner scan dast` runs a dynamic scan against a live target: web applications and
APIs, anonymous or logged in (including TOTP/MFA).

It runs in Docker; plan for about 4 GB of free memory, of which the scanner alone may use 3 GB.

**Active scans (`standard`, `extended`, `comprehensive` and every `--api-spec` scan) attack the
target.** Only run them against systems you are allowed to test.

## Quick start

```bash
# Web app, passive scan (nothing is attacked)
accuknox-aspm-scanner scan dast --scan-type baseline --target https://example.com

# Web app with a simple login
DAST_PASSWORD='your-password' accuknox-aspm-scanner scan dast --scan-type standard --target https://example.com \
  --login-url https://example.com/login --username user@example.com \
  --logged-in-regex "Welcome" --logged-out-regex "Sign In" --login-fallback-url https://example.com/dashboard

# Web app with MFA: a recorded login plus the secret key of the authenticator app
DAST_TOTP_SECRET=BASE32SECRET accuknox-aspm-scanner scan dast --scan-type standard --target https://example.com \
  --zst-script ./login.zst

# API with login (10 min of attacks; use standard, extended or comprehensive for more)
DAST_PASSWORD='your-password' accuknox-aspm-scanner scan dast --scan-type api --target https://api.example.com \
  --api-spec openapi.json --username user@example.com

# API with a ready-made token or API key
DAST_PASSWORD='token' accuknox-aspm-scanner scan dast --scan-type api --target https://api.example.com \
  --api-spec openapi.json
```

Credentials can be flags or exports. A flag wins over its variable; exports are safer, because flags
show up in the process list and CI logs. `--password` and `--totp-secret` still work, and log a warning
that names their variable.

| Flag | Export |
|---|---|
| `--login-url` | `DAST_LOGIN_URL` |
| `--username` | `DAST_USERNAME` |
| `--password` | `DAST_PASSWORD` |
| `--logged-in-regex` | `DAST_LOGGED_IN_REGEX` |
| `--logged-out-regex` | `DAST_LOGGED_OUT_REGEX` |
| `--login-fallback-url` | `DAST_LOGIN_FALLBACK_URL` |
| `--zst-script` | `DAST_ZST_SCRIPT` |
| `--totp-secret` | `DAST_TOTP_SECRET` |

To run locally without uploading: `scan --skip-upload --keep-results dast ...`.

## On-prem

```bash
export SCAN_IMAGE=registry.local/accuknox-dast:1.0.0
accuknox-aspm-scanner scan dast --scan-type baseline --target https://app.internal
```

- The default image is `public.ecr.aws/k9v9d5v2/accuknox-dast`, in the version each CLI release was made with
  (`aspm_cli/dast_runner/release.txt`).
- Copy the DAST scanner image to your registry, or load it on the
  machine with `docker save` / `docker load`. An image that is already present is used as it is, without
  contacting a registry; run `docker pull` to update it.
- `SCAN_IMAGE` applies to every scanner, so set it only for
  the DAST scan.
- Update checks are turned off, so no internet access is needed. This does not cover the quick scripts
  (`--options` without login, or `--scan-type api` without `--api-spec`).
- API behind an internal CA: set `REQUESTS_CA_BUNDLE` to your CA file and it is used in the container too.

With AccuKnox upload — `export` them once and omit the flags, or pass `--endpoint`/`--label`/`--token`
explicitly. Keep the token in `ACCUKNOX_TOKEN`: `--token` puts it on the command line, and logs a warning. The endpoint is only needed when the token does not name the server, as on-prem:

```bash
export ACCUKNOX_ENDPOINT=cspm.example.com  # on-prem only
export ACCUKNOX_LABEL=POC
export ACCUKNOX_TOKEN=abcd1234

accuknox-aspm-scanner scan dast --scan-type baseline --target https://example.com
```

`--endpoint`/`--label`/`--token` are **top-level `scan` flags** — they go *before* `dast`, not
after. Everything else (`--scan-type`, `--target`, `--options`, the login flags, `--severity-threshold`)
goes *after* `dast`.

## 1. Web scan (`--scan-type`)

| Type | What it does | Time |
|---|---|---|
| `baseline` | Passive scan only (with `--api-spec` it attacks, like every API scan) | 5-10 min |
| `standard` | Balances speed, depth and thoroughness | ~40 min |
| `extended` | Additional checks for deeper analysis | ~80 min |
| `comprehensive` | In-depth scan with maximum coverage | ~160 min |

Large applications can take longer: a `baseline` scan stops crawling after 20 minutes. The earlier type `full` still works.

- `--target <url>`: this URL and what is below it is scanned. In a scan with login, other hosts of the same domain
  that the app contacts while logging in, such as its API, are crawled and checked too, but not attacked.
- `--include-url <url>` / `--exclude-url <url>` (repeatable): also scan, or leave out, a URL and what is
  below it. Give a full URL or a path such as `/admin`. `--exclude-url` also takes a regular expression, such as
  `'.*/admin.*'`, and a path counts on every scanned host. Use `--include-url` to also attack an API on another host (`standard` and higher).
- `--options "-m <minutes>"`: limits each crawl.

`baseline` and `full` **with `--options`**, and without a login or `--include-url`/`--exclude-url`, run
the scanner's own quick script as in earlier versions (1 minute crawl unless `-m` says otherwise).

## 2. API scan (`--api-spec`)

```bash
DAST_PASSWORD='...' accuknox-aspm-scanner scan dast \
  --scan-type api --target https://api.example.com --api-spec openapi.json \
  --username "user@example.com"
```

- `--target`: base URL of the API. `--api-spec`: OpenAPI/Swagger definition, a file or a URL.
- `--scan-type`: active scan time, `api` or `baseline` (10 min), `standard` (45) or
  `extended`/`comprehensive` (180). All of them are active scans.
- `--include-url` / `--exclude-url`: scan only, or leave out, these: full URLs, paths of the definition such as
  `/admin`, or regular expressions. Nothing left out is requested, also not to prepare the scan.
- Real record ids are read from the API with GET requests, so `/orders/{id}` is tested with an id that exists.
- DELETE, PUT and PATCH operations are never sent, so the scan does not change or delete existing data.
  POST operations are always sent.

### Signing in

The definition decides how the credentials are used, no extra configuration needed:

| You give | What happens |
|---|---|
| username + password | Login request (the OAuth2 password URL or login operation in the definition, else `<target>/login`), then the returned token; HTTP Basic if the definition only has that |
| password only | Used as a ready-made token, or as the API key |

- `--login-url`: login endpoint, if it is not found from the definition.
- `--api-username-field` / `--api-token-field`: field names, if they are not detected.
- The token is renewed before it expires.
- A browser (SSO) login at `<prefix>/oauth2/<provider>/login` is detected and used for `<prefix>/*`. If it
  does not work, a warning is printed and that part is scanned without it.

### SOAP, GraphQL, or without `--api-spec`

Without `--api-spec`, `--target` is the definition and the scanner's own API script runs, without login:

```bash
accuknox-aspm-scanner scan dast \
  --scan-type api --target openapi.json --options "-f openapi -O https://example.com"
```

`-f openapi|soap|graphql` is the format, `-O <url>` the live site to test, `--schema <url-or-file>` the
GraphQL schema.

## 3. Web scan with login

A real headless Firefox logs in, so plain HTML forms and JS/SPA logins both work. The login is tested
first: if it fails, the scan stops with the reason instead of scanning anonymously. Screenshots of the
login, passed or failed, are saved in `dast-login-screenshots/`, replacing those of the previous scan.
They can show account details and are not uploaded to AccuKnox.

### Simple login (username and password)

All six are required:

| Flag | Meaning |
|---|---|
| `--login-url` | Login page |
| `--username`, `--password` | Credentials |
| `--logged-in-regex` | Text only a logged-in user sees, e.g. `Welcome` or `Dashboard` |
| `--logged-out-regex` | Text only a logged-out user sees, e.g. `Login` or `Sign In` |
| `--login-fallback-url` | Page after login that contains the logged-in text; it is checked for both during the scan |

### Recorded login (`--zst-script`) and MFA

Record the login with the AccuKnox DAST browser extension and give the `.zst` file, by path or by the start
of its name: `--zst-script Codeberg` finds `Codeberg-2026-11-11-09-51-24.zst` in the current directory.
The login page, username and password are read from it, so the simple login fields are not needed.
Record the whole login, submit button included.

If the recording types a one-time code, also give `--totp-secret`: the secret key of the authenticator app
(shown when MFA is set up, often under "can't scan the QR code?"). The recording only holds a code that has
expired; the key is not in it and cannot be read from it. `--totp-period`, `--totp-digits` and
`--totp-algorithm` are for keys that differ from the usual 30 seconds, 6 digits and SHA1.

A field typed before the username, such as a tenant or an organisation, is typed as recorded. If the login is
then not recognised, also give `--username` and `--password`, so the scanner knows which fields they are.

A recording contains the password in clear text: do not commit it.

Credentials are passed to the container over stdin, never written to the host, and removed from the
report, as are session cookies and tokens.

### Worked example: OWASP Juice Shop

For a local Juice Shop container
(`docker run -p 3000:3000 bkimminich/juice-shop`) and a registered test user:

```bash
DAST_PASSWORD='Test1234!' accuknox-aspm-scanner scan dast \
  --scan-type baseline --target http://host.docker.internal:3000 --options "-m 5" \
  --severity-threshold HIGH \
  --login-url "http://host.docker.internal:3000/#/login" \
  --username "tester@example.com" \
  --login-fallback-url "http://host.docker.internal:3000/rest/user/whoami" \
  --logged-in-regex "tester@example\.com" --logged-out-regex '"user":\{\}'
```

`host.docker.internal` resolves to the host machine from inside the scanner container on Docker
Desktop; swap it for your real target when scanning a deployed app.

### Tuning

| Variable | Meaning |
|---|---|
| `DAST_AUTH_SCAN_TIMEOUT` | Seconds one login test may take (1800) |
| `DAST_AUTH_PAGE_LOAD_WAIT_MS` | Wait before a recorded login types the TOTP code (60000) |
| `DAST_API_MAX_SCAN_MINS`, `DAST_API_MAX_RULE_MINS` | Active scan limits of an API scan in minutes; 0 is no limit |
| `DAST_API_DELAY_MS`, `DAST_API_THREADS` | Slow an API scan down |
| `DAST_API_STRENGTH`, `DAST_API_THRESHOLD`, `DAST_API_SKIP_RULES` | Active scan rules of an API scan |
| `DAST_API_TOKEN_REFRESH_MINS` | Renew the token this often instead of reading its expiry |

`DEBUG=TRUE` shows the scanner output, including which API operations were reached (`[COVERAGE]`).

### When a scan with login finds few pages

"Login succeeded" means the scanner signed in. It does not mean the application loaded for that account. Run
the scan with `DEBUG=TRUE` and read these lines:

| Line | What it shows |
|---|---|
| `Login step N (...)` | What the application requested at each login step and how it was answered. Queries and bodies are left out. An answer such as `500` or `403` after the last step means the application could not load its data for this account |
| `Session handling: ...; logged-in check: ...` | How the scanner keeps the session and how it checks that it is still logged in |
| `Login state during the scan, <host>: ...` | Per host: logins, failed logins, answers seen as logged in or logged out, and `401`/`403` answers |
| `Job spiderAjax found N URLs` | Pages the browser crawl found. Below 5 after a login, the scan warns |

Then sign in by hand in a private browser window, which starts empty like the scanner's browser, or try another
account. If the application calls an API on another domain, add it with `--include-url`.

## Uploading results

`--endpoint`/`--label`/`--token` (top-level `scan` flags, before `dast`) can be passed on the
command line or left unset and picked up from `ACCUKNOX_ENDPOINT`/`ACCUKNOX_LABEL`/
`ACCUKNOX_TOKEN` in the environment — most CI setups just `export` these once rather than passing
them on every invocation. Use `--skip-upload --keep-results` to run locally without uploading and
keep `results.json` for inspection.
