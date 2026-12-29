import hashlib
import os
import platform
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import urllib.request
import zipfile
from pathlib import Path

from aspm_cli.utils.docker_runtime import cpu_arch, local_tool_install_supported, platform_name
from aspm_cli.utils.logger import Logger
from aspm_cli.utils.tls import download_context


# Keep versions aligned with utils/prepare-aspm-scanners.sh where possible.
# Darwin SAST uses a slightly newer OpenGrep so both arm64 and x86_64 assets exist.
CHECKOV_VERSION = "3.2.458"
TRUFFLEHOG_VERSION = "3.90.3"
TRIVY_VERSION = "0.69.3"
GITLEAKS_VERSION = "8.24.2"
SONAR_SCANNER_VERSION = "7.1.0.4889"
OPENGREP_VERSION_LINUX = "v1.0.0-alpha.14"
OPENGREP_VERSION_DARWIN = "v1.22.0"
OPENGREP_RULES_COMMIT = "f1d2b562b414783763fd02a6ed2736eaed622efa"

# Tools with native macOS installers (Intel x86_64 + Apple Silicon arm64).
DARWIN_SUPPORTED_TOOLS = frozenset({
    "codeassure",
    "iac",
    "sast",
    "secret",
    "container",
    "syft",
    "gitleaks",
    "sq-sast",
})

# Tools with native Windows installers (x86_64 / amd64).
WINDOWS_SUPPORTED_TOOLS = frozenset({
    "iac",
    "sast",
    "secret",
    "container",
    "syft",
    "gitleaks",
    "sq-sast",
    "codeassure",
})


# SHA-256 of every file the installers download. Change a version or URL together with its hash: a
# download that does not match is deleted and the install fails, so a swapped or truncated file never
# runs. A download with no pinned hash is refused (see ToolDownloader._download_file).
# Syft and AI SAST are pinned in tool/syft.py and tool/ai_sast.py.
# Trivy: from the release's own trivy_<version>_checksums.txt.
TRIVY_SHA256 = {
    f"trivy_{TRIVY_VERSION}_macOS-64bit.tar.gz": "fec4a9f7569b624dd9d044fca019e5da69e032700edbb1d7318972c448ec2f4e",
    f"trivy_{TRIVY_VERSION}_macOS-ARM64.tar.gz": "a2f2179afd4f8bb265ca3c7aefb56a666bc4a9a411663bc0f22c3549fbc643a5",
    f"trivy_{TRIVY_VERSION}_windows-64bit.zip": "74362dc711383255308230ecbeb587eb1e4e83a8d332be5b0259afac6e0c2224",
}
# AccuKnox Linux tool bundles (the URLs in ToolDownloader.TOOL_URLS), hashed when pinned.
LINUX_TARBALL_SHA256 = {
    "iac": "9dfa1541d16aa5d0817db36c43c30b57ba508ae1b22bdf8813dc9384fd9b1090",
    "container": "55c0750f30fdbf59e8c8b6b8874f60bad1f503499ba3cc8422c99203b7a52792",
    "secret": "2fe0c40502796fab0e2b544d13d48bf97e68b053f3e131ede5962753f6aa4891",
    "sq-sast": "22daa837206167d7836f389d03614737c84fb6df6ca30c4ad2b2b42e841a76bb",
    "sast": "5a4eabcfcde94755de2dddee1fda36e40d3e6141a2a671e329c46c9de6b4e2e5",
    "dast": "3fcfe4f6a121f3edcc0c2fbaef74bfcd4c3f5ecc2fcb348d00fe9bf483605607",
    "gitleaks":"d1647c79e6892e71405d96d5d08d8e2b4d7fa9e19cb9fc25ff628b5efffcd6a6",
}


def github_asset(repo: str, tag: str, name: str) -> str:
    return f"https://github.com/{repo}/releases/download/{tag}/{name}"


def sonar_asset(name: str) -> str:
    return f"https://binaries.sonarsource.com/Distribution/sonar-scanner-cli/{name}"


# The macOS and Windows vendor downloads, by URL. TruffleHog and Gitleaks: from each release's own
# checksums file. sonar-scanner: from the .sha256 file SonarSource publishes beside each zip. Checkov
# and OpenGrep publish no checksum files, so these are the SHA-256 of their release assets.
PINNED_SHA256 = {
    github_asset("bridgecrewio/checkov", CHECKOV_VERSION, "checkov_darwin_X86_64.zip"):
        "072b10b84cd62ead28bb5bba545ff56dfbca1ec3e4263ae3d839af130a85b4f8",
    github_asset("bridgecrewio/checkov", CHECKOV_VERSION, "checkov_windows_X86_64.zip"):
        "ac0125233fee42f08c29644cd5aee92d9346c299aefd6871af840d4356ff2320",
    github_asset("opengrep/opengrep", OPENGREP_VERSION_DARWIN, "opengrep_osx_arm64"):
        "6105ab78eca041fcb9f83055939088ba8f96a6cb66683ceced39652938b217ce",
    github_asset("opengrep/opengrep", OPENGREP_VERSION_DARWIN, "opengrep_osx_x86"):
        "e9733c7ac4ad16ac5bbbcbff0264478c7b524d6750f29c847f93aacee3315d2b",
    github_asset("opengrep/opengrep", OPENGREP_VERSION_DARWIN, "opengrep_windows_x86.exe"):
        "f4f91b0a6268318df1dbb63e11f0ba2e9fdc355fa27d1de8fe9abf6c8a8e9efa",
    github_asset("trufflesecurity/trufflehog", f"v{TRUFFLEHOG_VERSION}", f"trufflehog_{TRUFFLEHOG_VERSION}_darwin_amd64.tar.gz"):
        "81a4785dde9aa73ac29f303ed4fa2515d6a4c7ea4fed74c620338f6fe2cd7c8b",
    github_asset("trufflesecurity/trufflehog", f"v{TRUFFLEHOG_VERSION}", f"trufflehog_{TRUFFLEHOG_VERSION}_darwin_arm64.tar.gz"):
        "8cfc6739fdbfe490640933fb541ba06e0cf370491ac06e717d28567ebdee31d1",
    github_asset("trufflesecurity/trufflehog", f"v{TRUFFLEHOG_VERSION}", f"trufflehog_{TRUFFLEHOG_VERSION}_windows_amd64.tar.gz"):
        "7a628715dec7a079154e38d2547c0db35b3a3c428c2e0cc7594fb012e60decc0",
    github_asset("gitleaks/gitleaks", f"v{GITLEAKS_VERSION}", f"gitleaks_{GITLEAKS_VERSION}_darwin_arm64.tar.gz"):
        "90d13686937ac7429b97a3acbf1e1d0ce90d92ae2d0cf46a690bd8ae5230bea0",
    github_asset("gitleaks/gitleaks", f"v{GITLEAKS_VERSION}", f"gitleaks_{GITLEAKS_VERSION}_darwin_x64.tar.gz"):
        "bc3c46f8039ba716ba8461fa6745c9d1cfb90ca2f5f881d8d0cf66b7ba7b742c",
    github_asset("gitleaks/gitleaks", f"v{GITLEAKS_VERSION}", f"gitleaks_{GITLEAKS_VERSION}_windows_x64.zip"):
        "cc47fdc0364964e2d346fbbcbe4cc87f34d490b2647508fb05930d0ec2fbff07",
    sonar_asset(f"sonar-scanner-cli-{SONAR_SCANNER_VERSION}-macosx-aarch64.zip"):
        "9ad8c5da9e9665c065328b86adb3f33ef43801347ecb3ff1ec27d598ac37b449",
    sonar_asset(f"sonar-scanner-cli-{SONAR_SCANNER_VERSION}-macosx-x64.zip"):
        "08ad1e75994d91a17016ce55248d0827b62a757b263917234ea2d89bee8f136d",
    sonar_asset(f"sonar-scanner-cli-{SONAR_SCANNER_VERSION}-windows-x64.zip"):
        "64c5154d3d924eb2e03386f10eecb3ec4132298e2c1bf0b60a0d0195cd51a555",
}

OPENGREP_RULES_URL = f"https://api.github.com/repos/opengrep/opengrep-rules/tarball/{OPENGREP_RULES_COMMIT}"
# GitHub builds this tarball on request, so its bytes may change while the files in it can't (they are
# the commit's). Pin the files instead: see archive_tree_sha256.
OPENGREP_RULES_TREE_SHA256 = "30e655499e1123823c3b58446fcbbd382959ce3d4a89e8479d1652272d6db505"


class ChecksumMismatch(ValueError):
    """A downloaded file does not match its pinned SHA-256."""


class UnpinnedDownload(ValueError):
    """A download has no pinned SHA-256, so it is refused."""


def archive_tree_sha256(tar_path) -> str:
    """SHA-256 over every entry of a .tar.gz: its path (without the top-level folder) and its content.

    The same files give the same digest whatever the archive's order, timestamps or compression. It is
    read in memory, so nothing is written to disk before the check (on Windows, Defender quarantines
    some of the rules repo's sample files as soon as they are written).
    """
    entries = []
    with tarfile.open(tar_path, "r:gz") as tar:
        for member in tar:
            if member.isdir():
                continue
            name = member.name.split("/", 1)[1] if "/" in member.name else member.name
            if member.isfile():
                entries.append((name, "file", hashlib.sha256(tar.extractfile(member).read()).hexdigest()))
            else:
                entries.append((name, "link" if member.issym() or member.islnk() else "other", member.linkname))
    digest = hashlib.sha256()
    for name, kind, value in sorted(entries):
        digest.update(f"{name}\0{kind}\0{value}\n".encode())
    return digest.hexdigest()


class ToolDownloader:
    TOOL_URLS = {
        "Windows": {
            # Windows local install uses upstream vendor binaries (see _install_windows_*).
        },
        # Each URL points at one fixed release asset whose SHA-256 is pinned in LINUX_TARBALL_SHA256.
        # Do not move these to a new release when bumping the version: the release workflow rebuilds
        # the bundles, so a new release's file has a different checksum even when its contents match.
        # AI SAST (codeassure, context-graph) is not here: it installs from this release's
        # ai-sast-SHA256SUMS (see tool/ai_sast.py).
        "Linux": {
            "iac":"https://github.com/accuknox/aspm-scanner-cli/releases/download/v0.10.1/iac.tar.gz",
            "container": "https://github.com/accuknox/aspm-scanner-cli/releases/download/v0.10.1/container.tar.gz",
            "secret": "https://github.com/accuknox/aspm-scanner-cli/releases/download/v0.10.1/secret.tar.gz",
            "sq-sast": "https://github.com/accuknox/aspm-scanner-cli/releases/download/v0.10.1/sq-sast.tar.gz",
            "sast": "https://github.com/accuknox/aspm-scanner-cli/releases/download/v0.10.1/sast.tar.gz",
            "dast": "https://github.com/accuknox/aspm-scanner-cli/releases/download/v0.10.1/dast.tar.gz",
            "gitleaks": "https://github.com/accuknox/aspm-scanner-cli/releases/download/v0.15.2-rc.3/gitleaks.tar.gz",
        },
    }

    def __init__(self):
        self.system = platform.system()
        self.is_windows = self.system == "Windows"
        self.is_darwin = self.system == "Darwin"

        if self.is_windows:
            self.install_dir = Path(os.getenv("USERPROFILE")) / "AppData" / "Local" / "Programs" / "AccuKnox"
        else:
            self.install_dir = Path.home() / ".local" / "bin" / "accuknox"

        self.install_dir.mkdir(parents=True, exist_ok=True)

    def download_tool(self, tool_type, overwrite=False):
        if tool_type == "codeassure":
            from aspm_cli.tool.ai_sast import install_ai_sast
            return install_ai_sast(self.install_dir, overwrite)
        if tool_type == "syft":
            from aspm_cli.tool.syft import install_syft
            return install_syft(self.install_dir, overwrite)
        if not local_tool_install_supported():
            Logger.get_logger().error(
                f"Local scanner tool install is not supported on {platform_name()}. "
                "Install Docker and run scans with --container-mode."
            )
            return False

        if self.is_windows:
            return self._download_windows_tool(tool_type, overwrite=overwrite)

        if self.is_darwin:
            return self._download_darwin_tool(tool_type, overwrite=overwrite)

        return self._download_linux_tarball(tool_type, overwrite=overwrite)

    def _download_linux_tarball(self, tool_type, overwrite=False):
        download_url = self.TOOL_URLS.get("Linux", {}).get(tool_type)
        if not download_url:
            Logger.get_logger().error(f"No download URL found for {tool_type} on {self.system}")
            return False

        destination = self.install_dir / tool_type
        if not self._prepare_destination(destination, tool_type, overwrite):
            return False

        Logger.get_logger().debug(f"Downloading {tool_type} from {download_url}")
        return self._download_and_extract_tar_gz(download_url, self.install_dir, tool_type)

    def _download_darwin_tool(self, tool_type, overwrite=False):
        if tool_type not in DARWIN_SUPPORTED_TOOLS:
            Logger.get_logger().error(
                f"Local install for '{tool_type}' is not available on macOS yet. "
                f"Supported local tools: {', '.join(sorted(DARWIN_SUPPORTED_TOOLS))}. "
                "Use --container-mode for this scanner, or install Docker Desktop."
            )
            return False

        try:
            arch = cpu_arch()
        except ValueError as e:
            Logger.get_logger().error(str(e))
            return False

        destination = self.install_dir / tool_type
        # sast layout uses a folder named "sast"; sq-sast folder; others are files or folders
        dest_paths = {
            "iac": self.install_dir / "iac",
            "secret": self.install_dir / "secret",
            "container": self.install_dir / "container",
            "gitleaks": self.install_dir / "gitleaks",
            "sast": self.install_dir / "sast",
            "sq-sast": self.install_dir / "sq-sast",
        }
        destination = dest_paths[tool_type]
        if not self._prepare_destination(destination, tool_type, overwrite):
            return False

        installers = {
            "iac": self._install_darwin_iac,
            "sast": self._install_darwin_sast,
            "secret": self._install_darwin_secret,
            "container": self._install_darwin_container,
            "gitleaks": self._install_darwin_gitleaks,
            "sq-sast": self._install_darwin_sq_sast,
        }
        try:
            return installers[tool_type](arch)
        except Exception as e:
            Logger.get_logger().error(f"Failed to install {tool_type} for macOS ({arch}): {e}")
            return False

    def _prepare_destination(self, destination: Path, tool_type: str, overwrite: bool) -> bool:
        if destination.exists():
            if overwrite:
                Logger.get_logger().debug(f"Overwriting existing {tool_type} at {destination}")
                try:
                    if destination.is_dir():
                        shutil.rmtree(destination)
                    else:
                        destination.unlink()
                except Exception as e:
                    Logger.get_logger().error(f"Failed to remove existing {tool_type}: {e}")
                    return False
            else:
                Logger.get_logger().warning(f"{tool_type} already exists. Skipping download.")
                return True
        return True

    def _fetch(self, url: str, dest: Path):
        Logger.get_logger().debug(f"Downloading {url}")
        # timeout is per socket read, so slow-but-moving big downloads still finish
        with urllib.request.urlopen(url, timeout=60, context=download_context()) as r, open(dest, "wb") as f:
            shutil.copyfileobj(r, f)

    def _download_file(self, url: str, dest: Path, sha256):
        """Download url to dest and check it against its pinned SHA-256. With no pin, nothing is downloaded."""
        if not (isinstance(sha256, str) and re.fullmatch(r"[0-9a-f]{64}", sha256)):
            raise UnpinnedDownload(f"No pinned SHA-256 for {url}; refusing to install an unverified file")
        self._fetch(url, dest)
        digest = hashlib.sha256()
        with open(dest, "rb") as f:
            for chunk in iter(lambda: f.read(1024 * 1024), b""):
                digest.update(chunk)
        if digest.hexdigest() != sha256:
            Path(dest).unlink(missing_ok=True)
            raise ChecksumMismatch(f"Checksum mismatch for {url}; the download was discarded")

    def _download_rules(self, tar_path: Path):
        """The OpenGrep rules tarball, checked against the pinned SHA-256 of the files in it."""
        self._fetch(OPENGREP_RULES_URL, tar_path)
        if archive_tree_sha256(tar_path) != OPENGREP_RULES_TREE_SHA256:
            Path(tar_path).unlink(missing_ok=True)
            raise ChecksumMismatch(f"Checksum mismatch for {OPENGREP_RULES_URL}; the download was discarded")

    def _download_and_extract_tar_gz(self, url: str, extract_to: Path, tool_type: str) -> bool:
        with tempfile.NamedTemporaryFile(suffix=".tar.gz", delete=False) as tmp:
            tmp_name = tmp.name
        try:
            self._download_file(url, Path(tmp_name), LINUX_TARBALL_SHA256.get(tool_type))
            with tarfile.open(tmp_name, "r:gz") as tar:
                members = tar.getmembers()
                if not members:
                    Logger.get_logger().error(f"Archive for {tool_type} is empty.")
                    return False
                tar.extractall(path=extract_to)
            Logger.get_logger().debug(f"Extracted {tool_type} to {extract_to}")
            return True
        except Exception as e:
            Logger.get_logger().error(f"Failed to extract {tool_type}: {e}")
            return False
        finally:
            if os.path.exists(tmp_name):
                os.unlink(tmp_name)

    def _chmod_x(self, path: Path):
        path.chmod(path.stat().st_mode | 0o111)

    def _install_darwin_iac(self, arch: str) -> bool:
        """
        Install Checkov as ``iac``.

        Bridgecrew's published ``checkov_darwin_X86_64.zip`` is mislabeled — the binary
        inside is arm64. Use that zip on Apple Silicon. On Intel macOS, install Checkov
        into a dedicated venv via pip (no usable x86_64 standalone zip).
        """
        dest = self.install_dir / "iac"
        venv_dir = self.install_dir / "iac-venv"

        if arch == "x86_64":
            # The one install not pinned by hash: pip resolves Checkov's dependencies from PyPI.
            Logger.get_logger().info(
                "Checkov's published Darwin standalone zip is arm64-only; "
                f"installing Checkov {CHECKOV_VERSION} via pip for Intel Mac."
            )
            if venv_dir.exists():
                shutil.rmtree(venv_dir)
            subprocess.run([sys.executable, "-m", "venv", str(venv_dir)], check=True)
            pip = venv_dir / "bin" / "pip"
            subprocess.run(
                [str(pip), "install", "--upgrade", "pip"],
                check=True,
                capture_output=True,
            )
            subprocess.run(
                [str(pip), "install", f"checkov=={CHECKOV_VERSION}"],
                check=True,
            )
            checkov_bin = venv_dir / "bin" / "checkov"
            if not checkov_bin.exists():
                raise FileNotFoundError(f"checkov not found after pip install at {checkov_bin}")
            dest.write_text(
                "#!/bin/sh\n"
                f'exec "{checkov_bin}" "$@"\n',
                encoding="utf-8",
            )
            self._chmod_x(dest)
            return True

        # Apple Silicon: use the mislabeled standalone zip (contains arm64 Mach-O).
        zip_name = "checkov_darwin_X86_64.zip"
        Logger.get_logger().info(
            "Installing Checkov Darwin standalone build "
            f"(asset name {zip_name}; binary is arm64)."
        )
        url = github_asset("bridgecrewio/checkov", CHECKOV_VERSION, zip_name)
        with tempfile.TemporaryDirectory() as tmp:
            zip_path = Path(tmp) / zip_name
            self._download_file(url, zip_path, PINNED_SHA256.get(url))
            with zipfile.ZipFile(zip_path, "r") as zf:
                zf.extractall(tmp)
            src = Path(tmp) / "dist" / "checkov"
            if not src.exists():
                candidates = list(Path(tmp).rglob("checkov"))
                if not candidates:
                    raise FileNotFoundError("checkov binary not found in archive")
                src = candidates[0]
            shutil.copy2(src, dest)
            self._chmod_x(dest)
        return True

    def _install_darwin_sast(self, arch: str) -> bool:
        binary_name = "opengrep_osx_arm64" if arch == "arm64" else "opengrep_osx_x86"
        url = github_asset("opengrep/opengrep", OPENGREP_VERSION_DARWIN, binary_name)
        sast_dir = self.install_dir / "sast"
        sast_dir.mkdir(parents=True, exist_ok=True)
        dest = sast_dir / "sast"
        self._download_file(url, dest, PINNED_SHA256.get(url))
        self._chmod_x(dest)

        with tempfile.TemporaryDirectory() as tmp:
            tar_path = Path(tmp) / "rules.tar.gz"
            self._download_rules(tar_path)
            extract_dir = Path(tmp) / "rules_extract"
            extract_dir.mkdir()
            with tarfile.open(tar_path, "r:gz") as tar:
                tar.extractall(path=extract_dir)
            # GitHub API tarball has a top-level repo-commit directory
            children = [p for p in extract_dir.iterdir() if p.is_dir()]
            rules_src = children[0] if children else extract_dir
            for noise in (".pre-commit-config.yaml", "stats", ".github"):
                noise_path = rules_src / noise
                if noise_path.is_dir():
                    shutil.rmtree(noise_path)
                elif noise_path.exists():
                    noise_path.unlink()
            rules_dest = sast_dir / "rules"
            if rules_dest.exists():
                shutil.rmtree(rules_dest)
            shutil.copytree(rules_src, rules_dest)
        return True

    def _install_darwin_secret(self, arch: str) -> bool:
        hog_arch = "arm64" if arch == "arm64" else "amd64"
        tar_name = f"trufflehog_{TRUFFLEHOG_VERSION}_darwin_{hog_arch}.tar.gz"
        url = github_asset("trufflesecurity/trufflehog", f"v{TRUFFLEHOG_VERSION}", tar_name)
        with tempfile.TemporaryDirectory() as tmp:
            tar_path = Path(tmp) / tar_name
            self._download_file(url, tar_path, PINNED_SHA256.get(url))
            with tarfile.open(tar_path, "r:gz") as tar:
                tar.extractall(path=tmp)
            src = Path(tmp) / "trufflehog"
            dest = self.install_dir / "secret"
            shutil.copy2(src, dest)
            self._chmod_x(dest)
        return True

    def _install_darwin_container(self, arch: str) -> bool:
        # AccuKnox Trivy fork does not publish Darwin builds; use Aqua Trivy at the same version.
        aqua_arch = "ARM64" if arch == "arm64" else "64bit"
        tar_name = f"trivy_{TRIVY_VERSION}_macOS-{aqua_arch}.tar.gz"
        url = f"https://github.com/aquasecurity/trivy/releases/download/v{TRIVY_VERSION}/{tar_name}"
        with tempfile.TemporaryDirectory() as tmp:
            tar_path = Path(tmp) / tar_name
            self._download_file(url, tar_path, TRIVY_SHA256.get(tar_name))
            with tarfile.open(tar_path, "r:gz") as tar:
                tar.extractall(path=tmp)
            src = Path(tmp) / "trivy"
            dest = self.install_dir / "container"
            shutil.copy2(src, dest)
            self._chmod_x(dest)
        return True

    def _install_darwin_gitleaks(self, arch: str) -> bool:
        gl_arch = "arm64" if arch == "arm64" else "x64"
        tar_name = f"gitleaks_{GITLEAKS_VERSION}_darwin_{gl_arch}.tar.gz"
        url = github_asset("gitleaks/gitleaks", f"v{GITLEAKS_VERSION}", tar_name)
        with tempfile.TemporaryDirectory() as tmp:
            tar_path = Path(tmp) / tar_name
            self._download_file(url, tar_path, PINNED_SHA256.get(url))
            with tarfile.open(tar_path, "r:gz") as tar:
                tar.extractall(path=tmp)
            src = Path(tmp) / "gitleaks"
            dest = self.install_dir / "gitleaks"
            shutil.copy2(src, dest)
            self._chmod_x(dest)
        return True

    def _install_darwin_sq_sast(self, arch: str) -> bool:
        sq_arch = "aarch64" if arch == "arm64" else "x64"
        zip_name = f"sonar-scanner-cli-{SONAR_SCANNER_VERSION}-macosx-{sq_arch}.zip"
        url = sonar_asset(zip_name)
        with tempfile.TemporaryDirectory() as tmp:
            zip_path = Path(tmp) / zip_name
            self._download_file(url, zip_path, PINNED_SHA256.get(url))
            with zipfile.ZipFile(zip_path, "r") as zf:
                zf.extractall(tmp)
            # Prefer extracted dirs only (the zip filename also matches sonar-scanner*).
            extracted = next(
                (p for p in Path(tmp).iterdir() if p.is_dir() and p.name.startswith("sonar-scanner")),
                None,
            )
            if extracted is None:
                raise FileNotFoundError("sonar-scanner directory not found in archive")
            dest = self.install_dir / "sq-sast"
            if dest.exists():
                shutil.rmtree(dest)
            shutil.copytree(extracted, dest)
            # Zip extractions often lose +x; restore execute bits on launcher + JRE.
            for folder in (dest / "bin", dest / "jre" / "bin"):
                if folder.is_dir():
                    for helper in folder.iterdir():
                        if helper.is_file():
                            self._chmod_x(helper)
        return True

    def _download_windows_tool(self, tool_type, overwrite=False):
        if tool_type not in WINDOWS_SUPPORTED_TOOLS:
            Logger.get_logger().error(
                f"Local install for '{tool_type}' is not available on Windows yet. "
                f"Supported local tools: {', '.join(sorted(WINDOWS_SUPPORTED_TOOLS))}. "
                "Use --container-mode for this scanner, or install Docker Desktop."
            )
            return False

        # Prefer checking both extensionless and .exe destinations for overwrite.
        dest_candidates = {
            "iac": [self.install_dir / "iac.exe", self.install_dir / "iac"],
            "secret": [self.install_dir / "secret.exe", self.install_dir / "secret"],
            "container": [self.install_dir / "container.exe", self.install_dir / "container"],
            "gitleaks": [self.install_dir / "gitleaks.exe", self.install_dir / "gitleaks"],
            "sast": [self.install_dir / "sast"],
            "sq-sast": [self.install_dir / "sq-sast"],
        }
        for destination in dest_candidates[tool_type]:
            if destination.exists() and not self._prepare_destination(destination, tool_type, overwrite):
                return False

        installers = {
            "iac": self._install_windows_iac,
            "sast": self._install_windows_sast,
            "secret": self._install_windows_secret,
            "container": self._install_windows_container,
            "gitleaks": self._install_windows_gitleaks,
            "sq-sast": self._install_windows_sq_sast,
        }
        try:
            return installers[tool_type]()
        except Exception as e:
            Logger.get_logger().error(f"Failed to install {tool_type} for Windows: {e}")
            return False

    def _find_extracted_file(self, root: Path, names) -> Path:
        for name in names:
            direct = root / name
            if direct.exists():
                return direct
            matches = list(root.rglob(name))
            if matches:
                return matches[0]
        raise FileNotFoundError(f"Could not find any of {names} under {root}")

    def _install_windows_iac(self) -> bool:
        zip_name = "checkov_windows_X86_64.zip"
        url = github_asset("bridgecrewio/checkov", CHECKOV_VERSION, zip_name)
        with tempfile.TemporaryDirectory() as tmp:
            zip_path = Path(tmp) / zip_name
            self._download_file(url, zip_path, PINNED_SHA256.get(url))
            with zipfile.ZipFile(zip_path, "r") as zf:
                zf.extractall(tmp)
            src = self._find_extracted_file(Path(tmp), ["checkov.exe", "checkov"])
            dest = self.install_dir / "iac.exe"
            shutil.copy2(src, dest)
        return True

    def _install_windows_sast(self) -> bool:
        url = github_asset("opengrep/opengrep", OPENGREP_VERSION_DARWIN, "opengrep_windows_x86.exe")
        sast_dir = self.install_dir / "sast"
        sast_dir.mkdir(parents=True, exist_ok=True)
        dest = sast_dir / "sast.exe"
        self._download_file(url, dest, PINNED_SHA256.get(url))

        with tempfile.TemporaryDirectory() as tmp:
            tar_path = Path(tmp) / "rules.tar.gz"
            self._download_rules(tar_path)
            extract_dir = Path(tmp) / "rules_extract"
            extract_dir.mkdir()
            with tarfile.open(tar_path, "r:gz") as tar:
                tar.extractall(path=extract_dir)
            children = [p for p in extract_dir.iterdir() if p.is_dir()]
            rules_src = children[0] if children else extract_dir
            for noise in (".pre-commit-config.yaml", "stats", ".github"):
                noise_path = rules_src / noise
                if noise_path.is_dir():
                    shutil.rmtree(noise_path)
                elif noise_path.exists():
                    noise_path.unlink()
            rules_dest = sast_dir / "rules"
            if rules_dest.exists():
                shutil.rmtree(rules_dest)
            # Rules are yaml only. Skip the sample files: Defender quarantines some of them
            # (e.g. python-reverse-shell.py) and copytree then fails the whole install.
            shutil.copytree(
                rules_src,
                rules_dest,
                ignore=lambda d, names: [
                    n for n in names
                    if not (Path(d, n).is_dir() or n.endswith((".yaml", ".yml")))
                ],
            )
        return True

    def _install_windows_secret(self) -> bool:
        tar_name = f"trufflehog_{TRUFFLEHOG_VERSION}_windows_amd64.tar.gz"
        url = github_asset("trufflesecurity/trufflehog", f"v{TRUFFLEHOG_VERSION}", tar_name)
        with tempfile.TemporaryDirectory() as tmp:
            tar_path = Path(tmp) / tar_name
            self._download_file(url, tar_path, PINNED_SHA256.get(url))
            with tarfile.open(tar_path, "r:gz") as tar:
                tar.extractall(path=tmp)
            src = self._find_extracted_file(Path(tmp), ["trufflehog.exe", "trufflehog"])
            dest = self.install_dir / "secret.exe"
            shutil.copy2(src, dest)
        return True

    def _install_windows_container(self) -> bool:
        zip_name = f"trivy_{TRIVY_VERSION}_windows-64bit.zip"
        url = f"https://github.com/aquasecurity/trivy/releases/download/v{TRIVY_VERSION}/{zip_name}"
        with tempfile.TemporaryDirectory() as tmp:
            zip_path = Path(tmp) / zip_name
            self._download_file(url, zip_path, TRIVY_SHA256.get(zip_name))
            with zipfile.ZipFile(zip_path, "r") as zf:
                zf.extractall(tmp)
            src = self._find_extracted_file(Path(tmp), ["trivy.exe", "trivy"])
            dest = self.install_dir / "container.exe"
            shutil.copy2(src, dest)
        return True

    def _install_windows_gitleaks(self) -> bool:
        zip_name = f"gitleaks_{GITLEAKS_VERSION}_windows_x64.zip"
        url = github_asset("gitleaks/gitleaks", f"v{GITLEAKS_VERSION}", zip_name)
        with tempfile.TemporaryDirectory() as tmp:
            zip_path = Path(tmp) / zip_name
            self._download_file(url, zip_path, PINNED_SHA256.get(url))
            with zipfile.ZipFile(zip_path, "r") as zf:
                zf.extractall(tmp)
            src = self._find_extracted_file(Path(tmp), ["gitleaks.exe", "gitleaks"])
            dest = self.install_dir / "gitleaks.exe"
            shutil.copy2(src, dest)
        return True

    def _install_windows_sq_sast(self) -> bool:
        zip_name = f"sonar-scanner-cli-{SONAR_SCANNER_VERSION}-windows-x64.zip"
        url = sonar_asset(zip_name)
        with tempfile.TemporaryDirectory() as tmp:
            zip_path = Path(tmp) / zip_name
            self._download_file(url, zip_path, PINNED_SHA256.get(url))
            with zipfile.ZipFile(zip_path, "r") as zf:
                zf.extractall(tmp)
            extracted = next(
                (p for p in Path(tmp).iterdir() if p.is_dir() and p.name.startswith("sonar-scanner")),
                None,
            )
            if extracted is None:
                raise FileNotFoundError("sonar-scanner directory not found in archive")
            dest = self.install_dir / "sq-sast"
            if dest.exists():
                shutil.rmtree(dest)
            shutil.copytree(extracted, dest)
        return True
