import base64
import os
import re
import sys
import requests
import urllib3
import json
import logging
from colorama import Fore

from aspm_cli.utils.endpoint_allowlist import EndpointNotAllowed, check_endpoint_allowed, check_redirect
from aspm_cli.utils.logger import Logger
from aspm_cli.utils.spinner import Spinner


def tls_verify() -> bool:
    """TLS certificate verification for calls to the AccuKnox endpoint.

    On by default. Set ``ACCUKNOX_INSECURE=1`` (or ``true``/``yes``) to skip it for
    a lab or self-signed endpoint; the urllib3 warning is only silenced then.
    """
    if os.environ.get("ACCUKNOX_INSECURE", "").strip().lower() in ("1", "true", "yes"):
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
        return False
    return True

# Moved from original main.py
ALLOWED_SCAN_TYPES = [
    "iac",
    "sq-sast",
    "secret",
    "container",
    "sast",
    "dast",
    "sca",
    "sbom",
    "mobile",
    "ml-scan",
    "api-discovery",
]

def _build_endpoint_url(endpoint, api_path):
    """
    Build the full URL for API requests.
    If endpoint already includes protocol (http:// or https://), use it as-is.
    Otherwise, prepend https:// for production endpoints.
    Raises EndpointNotAllowed for a host that ACCUKNOX_ALLOWED_ENDPOINTS does not list.
    """
    if endpoint.startswith(("http://", "https://")):
        url = f"{endpoint}{api_path}"
    else:
        url = f"https://{endpoint}{api_path}"
    check_endpoint_allowed(url)
    return url

# A host name, an IPv4 address or a bracketed IPv6 address (on-prem), with optional scheme and port.
_ISSUER_HOST = re.compile(r"(https?://)?(\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9.-]+)(:\d+)?")
# Defaults that on-prem and local deployments leave in ``iss`` ("cspm.example.com", "localhost"):
# not where the Control Panel is, so such tokens still need --endpoint.
_PLACEHOLDER_HOST = re.compile(
    r"localhost|.+\.localhost|127(\.\d+){3}|::1|0\.0\.0\.0|(.+\.)?example\.(com|net|org)|.+\.(example|invalid|test)",
    re.IGNORECASE,
)


def endpoint_from_token(*tokens):
    """The Control Panel host named in the ``iss`` claim of the first token that has a usable one, or None.

    The claim is only read, not verified: it picks where the token is sent, and that
    server still checks the signature. Anything but a host (with optional scheme and port)
    is ignored; http:// is accepted on purpose, for on-prem Control Panels served over plain HTTP.
    """
    for token in tokens:
        try:
            payload = token.split(".")[1]
            issuer = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4))).get("iss")
        except (AttributeError, IndexError, ValueError, TypeError):
            continue
        match = _ISSUER_HOST.fullmatch(issuer) if isinstance(issuer, str) else None
        if match and not _PLACEHOLDER_HOST.fullmatch(match.group(2).strip("[]").rstrip(".")):
            return issuer
    return None


def clean_env_vars():
    """Removes surrounding quotes from all environment variables."""
    for key, value in os.environ.items():
        if value and (value.startswith(("'", '"')) and value.endswith(("'", '"'))):
            os.environ[key] = value[1:-1]

def print_banner():
    try:
        banner = r"""
        ┏━┓┏━╸┏━╸╻ ╻╻┏ ┏┓╻┏━┓╻ ╻ ┏━┓┏━┓┏━┓┏┳┓ ┏━┓┏━╸┏━┓┏┓╻┏┓╻┏━╸┏━┓
        ┣━┫┃  ┃  ┃ ┃┣┻┓┃┗┫┃ ┃┏╋┛ ┣━┫┗━┓┣━┛┃┃┃ ┗━┓┃  ┣━┫┃┗┫┃┗┫┣╸ ┣┳┛
        ╹ ╹┗━╸┗━╸┗━┛╹ ╹╹ ╹┗━┛╹ ╹ ╹ ╹┗━┛╹  ╹ ╹ ┗━┛┗━╸╹ ╹╹ ╹╹ ╹┗━╸╹┗╸
        """
        print(Fore.BLUE + banner)
    except:
        # Skipping if there are any issues with Unicode chars
        print(Fore.BLUE + "ACCUKNOX ASPM SCANNER")

def upload_results(file_path, endpoint, label, token, tenant_id, data_type, keep_file=False, extra_params=None):
    upload_exit_code = 1
    """Uploads scan results to the AccuKnox endpoint."""
    logger = Logger.get_logger()
    
    if not data_type:
        logger.error("data_type is required for artifact uploads")
        return upload_exit_code
    
    if not os.path.exists(file_path):
        logger.warning(f"Result file not found: {file_path}. Skipping upload.")
        return upload_exit_code

    try:
        check_endpoint_allowed(endpoint)
    except EndpointNotAllowed as exc:
        logger.error(f"Scan results not uploaded: {exc}")
        return upload_exit_code

    logger.info(f"Uploading scan results from {file_path} to {endpoint}...")
    headers = {
        "Authorization": f"Bearer {token}"
    }
    if tenant_id:
        headers["Tenant-Id"] = tenant_id
    api_path = "/api/v1/artifact/"
    params = {
        "data_type": data_type,
        "label_id": label,
        "save_to_s3": "true"
    }
    if tenant_id:
        params["tenant_id"] = tenant_id
    if extra_params:
        # Repository identity (repo_url, branch, commit_sha, ...) places the scan under repository > branch.
        params.update({k: v for k, v in extra_params.items() if v})
        logger.debug(f"Attaching scan to repository: {extra_params.get('repo_url', 'unknown')} @ {extra_params.get('branch', 'unknown branch')}")

    # Log request details when DEBUG is enabled
    if logger.level == logging.DEBUG:
        url = _build_endpoint_url(endpoint, api_path)
        file_size = os.path.getsize(file_path) if os.path.exists(file_path) else 0
        logger.debug(f"Upload URL: {url}")
        logger.debug(f"File: {file_path} ({file_size} bytes)")
        logger.debug(f"Parameters: {params}")

    spinner = Spinner(message="Uploading scan results...")
    try:
        spinner.start()

        with open(file_path, 'rb') as file:
            url = _build_endpoint_url(endpoint, api_path)
            response = requests.post(
                url,
                headers=headers,
                params=params,
                files={"file": file},
                verify=tls_verify(),
                hooks={"response": check_redirect},
            )
            response.raise_for_status()

        spinner.stop()
        Logger.log_with_color('INFO', "Scan results uploaded successfully!", Fore.GREEN)
        if logger.level == logging.DEBUG:
            logger.debug(f"Response: {response.json()}")
        upload_exit_code = 0

    except EndpointNotAllowed as e:
        spinner.stop()
        logger.error(f"Scan results not uploaded: {e}")

    except requests.exceptions.Timeout:
        spinner.stop()
        logger.error("Upload timed out after 60 seconds.")
        if logger.level == logging.DEBUG:
            logger.debug(f"Endpoint: {endpoint}")

    except requests.exceptions.SSLError as e: 
        spinner.stop()
        logger.error(f"SSL error occurred during upload: {e}")
        logger.error("TLS verification is on. For a self-signed endpoint, set ACCUKNOX_INSECURE=1 to skip it.")
        if logger.level == logging.DEBUG:
            logger.debug(f"SSL Error Type: {type(e).__name__}")
            logger.debug(f"Endpoint: {endpoint}")

    except requests.exceptions.ConnectionError as e:
        spinner.stop()
        logger.error(f"Connection error occurred during upload: {e}")
        if logger.level == logging.DEBUG:
            logger.debug(f"Connection Error Type: {type(e).__name__}")
            logger.debug(f"Endpoint: {endpoint}")

    except requests.exceptions.RequestException as e:
        spinner.stop()
        logger.error(f"Failed to upload scan results: {e}")
        if hasattr(e, 'response') and e.response is not None:
            logger.error(f"Response status: {e.response.status_code}")
            logger.error(f"Response body: {e.response.text}")

    except Exception as e:
        spinner.stop()
        logger.error(f"An unexpected error occurred during upload: {e}")
        if logger.level == logging.DEBUG:
            logger.debug(f"Error Type: {type(e).__name__}")

    finally:
        if os.path.exists(file_path):
            if not keep_file:
                os.remove(file_path)
            else:
                logger = Logger.get_logger()
                logger.info(f"Results file kept at: {file_path}")
    
    return upload_exit_code

def handle_failure(exit_code: int, softfail: bool, allow_softfail: bool = True):
    """
    Handles the exit code of an operation.
    The softfail flag is only honored when allow_softfail is True.
    """
    Logger.get_logger().debug(
        f"handle_failure invoked: exit_code={exit_code}, "
        f"softfail={softfail}, allow_softfail={allow_softfail}"
    )
    if exit_code != 0:
        message = f"Completed with non-zero exit code: {exit_code}."
        if softfail and allow_softfail:
            Logger.log_with_color('WARNING', f"{message} (Soft fail enabled, continuing.)", Fore.YELLOW)
        else:
            Logger.log_with_color('ERROR', f"{message} (Hard fail enabled, exiting.)", Fore.RED)
            sys.exit(exit_code)
    else:
        Logger.log_with_color('INFO', "Completed successfully with exit code 0.", Fore.GREEN)
