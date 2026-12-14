import argparse
import os
from aspm_cli.scanners.base_scanner import BaseScanner
from aspm_cli.utils.config import ConfigValidator
from aspm_cli.scan.container import ContainerScanner as OriginalContainerScanner

class ContainerScanner(BaseScanner):
    help_text = "Run a container image or filesystem SBOM scan"
    data_type_identifier = "TR"

    def add_arguments(self, parser: argparse.ArgumentParser):
        parser.add_argument(
            "--command",
            type=str,
            required=True,
            help=(
                "Scanner arguments (e.g. 'image nginx:latest' for image SBOM/vuln scan; "
                "'filesystem .' for repo SBOM with --generate-sbom)"
            )
        )
        parser.add_argument(
            "--container-mode",
            action="store_true",
            help="Run in container mode"
        )
        parser.add_argument(
            "--generate-sbom",
            action="store_true",
            help="Generate SBOM instead of running a vulnerability scan"
        )
        parser.add_argument(
            "--sbom-format",
            choices=("cyclonedx", "spdx"),
            default="cyclonedx",
            help="SBOM standard to generate with --generate-sbom (default: cyclonedx)"
        )
        parser.add_argument(
            "--sbom-author",
            type=str,
            default=None,
            help=(
                "Author recorded in the SBOM (CERT-In 'Author of SBOM data'). "
                "Default: ACCUKNOX_SBOM_AUTHOR, the CI actor, the git identity, then the scanner."
            )
        )
        parser.add_argument(
            "--sbom-output",
            type=str,
            default=None,
            help="Also write the finished SBOM to this file (the upload still uses ./results.json)"
        )
        parser.add_argument(
            "--sbom-version",
            type=int,
            default=None,
            help="Revision number written as the SBOM's version (CycloneDX 'version'); the scanner always writes 1"
        )
        parser.add_argument(
            "--sbom-vex",
            action="append",
            default=None,
            metavar="FILE",
            help=(
                "VEX file (OpenVEX, CycloneDX VEX or CSAF) to apply; repeatable. Trivy drops the CVEs it marks "
                "not affected or fixed, and the statements are recorded in the SBOM as vulnerabilities[].analysis"
            )
        )
        parser.add_argument(
            "--cert-in-check",
            action="store_true",
            help=(
                "Check the generated SBOM against the CERT-In minimum data fields and exit 1 "
                "unless it is conformant"
            )
        )
        parser.add_argument(
            "--enrich-licenses",
            action="store_true",
            help=(
                "Deprecated: filesystem SBOMs now always merge Syft's inventory. Kept for compatibility; "
                "unlike the default, it makes a missing Syft an error"
            ),
        )
        parser.add_argument(
            "--asset-name",
            dest="asset_name",
            help=(
                "SBOM only: name of the asset this SBOM is filed under in the project (the SBOM's root "
                "component). Default: the scanned path / image. Also ACCUKNOX_ASSET_NAME"
            ),
        )
        parser.add_argument(
            "--no-syft-merge",
            action="store_true",
            help="Filesystem SBOM only: do not merge Syft's inventory into the SBOM (Trivy only)",
        )
        parser.add_argument(
            "--no-build-probe",
            action="store_true",
            help=(
                "Do not read dependency versions from an existing build directory (CMakeCache.txt) or from a "
                "sandboxed CMake configure. Same as ACCUKNOX_BUILD_PROBE=off"
            ),
        )
        parser.add_argument(
            "--no-infer-deps",
            action="store_true",
            help=(
                "Filesystem SBOM only: do not infer dependencies from source (C/C++ includes, CMake, "
                "submodules, vendored trees) when no dependency tracker lists them"
            ),
        )

    def validate_config(self, args: argparse.Namespace, validator: ConfigValidator):
        validator.validate_container_scan(
            args.command,
            args.container_mode,
            generate_sbom=getattr(args, "generate_sbom", False),
        )

    def run_scan(self, args: argparse.Namespace) -> tuple[int, str]:
        if getattr(args, "no_build_probe", False):
            os.environ["ACCUKNOX_BUILD_PROBE"] = "off"
        # Instantiate and run the original scanner logic
        generate_sbom = getattr(args, "generate_sbom", False)
        enrich_licenses = getattr(args, "enrich_licenses", False)
        scanner = OriginalContainerScanner(
            args.command,
            args.container_mode,
            generate_sbom=generate_sbom,
            sbom_format=getattr(args, "sbom_format", "cyclonedx"),
            vex_files=getattr(args, "sbom_vex", None),
            enrich_licenses=enrich_licenses,
            syft_merge=not getattr(args, "no_syft_merge", False),
            infer_deps=not getattr(args, "no_infer_deps", False),
        )
        return scanner.run()