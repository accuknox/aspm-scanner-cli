"""Resolve which SonarQube project to fetch from a project key or a project URL."""
from __future__ import annotations

import os
import shlex
from dataclasses import dataclass
from typing import Optional
from urllib.parse import parse_qs, urlsplit

# First path segment of SonarQube UI pages that carry ?id=<project key>.
# Everything before it is the server URL, including any context path (/sonar).
_UI_ROUTES = {
    "dashboard", "project", "security_hotspots", "code", "component_measures",
    "project_activity", "summary", "project_issues", "issues", "component",
}

TOKEN_ENV_VARS = ("SONAR_TOKEN", "SQ_AUTH_TOKEN")
HOST_ENV_VARS = ("SONAR_HOST_URL", "SQ_URL")
ORG_ENV_VARS = ("SONAR_ORGANIZATION", "SQ_ORG")
# Properties that hold credentials. In a command line, other programs on the machine can read them.
SECRET_PROPERTIES = ("sonar.token", "sonar.login", "sonar.password")


@dataclass
class SonarTarget:
    project_key: Optional[str]
    host_url: Optional[str]
    token: Optional[str]
    organization: Optional[str]

    def missing(self) -> list[str]:
        problems = []
        if not self.project_key:
            problems.append("project key (pass --project <KEY or URL>)")
        if not self.host_url:
            problems.append(
                "SonarQube URL (pass --project <project URL>, or set "
                + " / ".join(HOST_ENV_VARS) + ")"
            )
        if not self.token:
            problems.append("SonarQube token (set " + " / ".join(TOKEN_ENV_VARS) + ")")
        return problems


def _env(names) -> Optional[str]:
    for name in names:
        value = os.getenv(name)
        if value:
            return value
    return None


def parse_project_url(url: str) -> tuple[str, str, Optional[str]]:
    """
    Split a SonarQube project URL into (host_url, project_key, organization).

    https://sonar.example.com/dashboard?id=KEY&branch=main
      -> ("https://sonar.example.com", "KEY", None)
    https://example.com/sonar/project/overview?id=KEY
      -> ("https://example.com/sonar", "KEY", None)
    """
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.netloc:
        raise ValueError(f"Not a SonarQube project URL: {url}")

    query = parse_qs(parts.query)
    key = (query.get("id") or [None])[0]
    if not key:
        raise ValueError(
            f"No project key in {url}: expected a project page URL such as "
            "https://<sonarqube>/dashboard?id=<PROJECT_KEY>"
        )

    segments = [s for s in parts.path.split("/") if s]
    base = []
    for segment in segments:
        if segment in _UI_ROUTES:
            break
        base.append(segment)
    host = f"{parts.scheme}://{parts.netloc}" + ("/" + "/".join(base) if base else "")

    org = (query.get("organization") or [None])[0]
    return host, key, org


def _defines(args: list[str]):
    """(index, prefix, name, value) of each property in sonar-scanner arguments.

    The scanner takes -Dname=value, -D name=value and --define name=value. ``index`` is the argument
    that holds name=value and ``prefix`` what comes before the name in it ("-D" or "").
    """
    i = 0
    while i < len(args):
        arg, prefix = args[i], "-D"
        if arg in ("-D", "--define") and i + 1 < len(args):
            i += 1
            arg, prefix = args[i], ""
        elif not arg.startswith("-D"):
            i += 1
            continue
        name_value = arg[len(prefix):]
        if "=" in name_value:
            name, value = name_value.split("=", 1)
            yield i, prefix, name, value
        i += 1


def parse_sonar_properties(command: Optional[str]) -> dict:
    """Map of -D properties in a sonar-scanner command (e.g. {"sonar.projectKey": "foo"})."""
    return {name: value for _, _, name, value in _defines(shlex.split(command or ""))}


def mask_secret_properties(args: list[str]) -> list[str]:
    """A copy of sonar-scanner arguments with the credential values replaced by ***, for logs."""
    masked = list(args)
    for i, prefix, name, _ in _defines(args):
        if name in SECRET_PROPERTIES:
            masked[i] = f"{prefix}{name}=***"
    return masked


def resolve_sonar_target(project: Optional[str], command: Optional[str]) -> SonarTarget:
    """
    Work out project key, server URL, token and organization.

    Order of precedence for each value: --project (key or URL), then the
    -Dsonar.* values in --command, then environment variables.
    """
    command_args = parse_sonar_properties(command)
    key = host = org = None
    if project:
        project = project.strip()
        if project.startswith(("http://", "https://")):
            host, key, org = parse_project_url(project)
        else:
            key = project

    return SonarTarget(
        project_key=key or command_args.get("sonar.projectKey"),
        host_url=(host or command_args.get("sonar.host.url") or _env(HOST_ENV_VARS) or "").rstrip("/") or None,
        token=command_args.get("sonar.token") or command_args.get("sonar.login") or _env(TOKEN_ENV_VARS),
        organization=org or command_args.get("sonar.organization") or _env(ORG_ENV_VARS),
    )
