import argparse
import os
import sys
from colorama import Fore, init

from aspm_cli.commands import command_registry
from aspm_cli.utils.common import clean_env_vars, print_banner
from aspm_cli.utils.logger import Logger
from aspm_cli.utils.preview import preview_enabled
from aspm_cli.utils.version import get_version

init(autoreset=True)

# Options whose value is a secret, and the variable to use instead. Other programs on the machine can read
# the command line, and shell history and CI logs keep it. The options still work, with a warning.
SECRET_OPTIONS = {
    "token": ("--token", "ACCUKNOX_TOKEN"),
    "gate_token": ("--gate-token", "ACCUKNOX_GATE_TOKEN"),
    "github_token": ("--github-token", "GITHUB_TOKEN"),
    "llm_api_key": ("--llm-api-key", "LLM_API_KEY"),
    "password": ("--password", "DAST_PASSWORD"),
    "totp_secret": ("--totp-secret", "DAST_TOTP_SECRET"),
}

def main():
    clean_env_vars()
    print_banner()

    parser = argparse.ArgumentParser(prog="accuknox-aspm-scanner", description="ASPM CLI Tool")
    parser.add_argument('--version', action='version', version=f"%(prog)s v{get_version()}")

    subparsers = parser.add_subparsers(dest="command", help="Available commands")

    # Register all commands from the registry. Preview commands stay usable but are left out of
    # --help unless ACCUKNOX_PREVIEW=true (argparse lists a sub-command only when given help=).
    visible = []
    for cmd_name, cmd_class in command_registry.items():
        cmd_instance = cmd_class()
        if getattr(cmd_instance, "preview", False) and not preview_enabled():
            cmd_parser = subparsers.add_parser(cmd_name)
        else:
            cmd_parser = subparsers.add_parser(cmd_name, help=cmd_instance.help_text)
            visible.append(cmd_name)
        cmd_instance.configure_parser(cmd_parser)
    subparsers.metavar = "{" + ",".join(visible) + "}"

    args = parser.parse_args()
    for dest, (option, env_var) in SECRET_OPTIONS.items():
        if getattr(args, dest, None):
            Logger.get_logger().warning(
                f"{option} puts a secret on the command line, where other programs on this machine can read it "
                f"and shell history and CI logs can keep it. Set the {env_var} environment variable instead."
            )

    if hasattr(args, 'func'):
        try:
            # Command classes directly execute via their 'func' attribute set in configure_parser
            args.func(args)
        except Exception as e:
            Logger.get_logger().error(f"Command execution failed: {e}")
            if os.getenv('DEBUG', 'FALSE').upper() == 'TRUE': # Optional: for more detailed debug
                Logger.get_logger().debug("--- Full Traceback ---")
                import traceback
                Logger.get_logger().debug(traceback.format_exc())
            # exit()/quit() are injected by the `site` module for interactive
            # use - not guaranteed present in a PyInstaller-frozen binary,
            # where this raised NameError and masked the real failure above.
            sys.exit(1)
    else:
        parser.print_help()

if __name__ == "__main__":
    main()