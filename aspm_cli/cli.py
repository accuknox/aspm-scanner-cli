import argparse
import os
import sys
from colorama import Fore, init

from aspm_cli.brand import apply_env_aliases, get_brand, rewrite
from aspm_cli.commands import command_registry
from aspm_cli.utils.common import clean_env_vars, print_banner
from aspm_cli.utils.logger import Logger
from aspm_cli.utils.preview import preview_enabled
from aspm_cli.utils.version import get_version

init(autoreset=True)


class BrandedArgumentParser(argparse.ArgumentParser):
    """Help, usage and error text in the brand's names. Unchanged for the AccuKnox brand."""

    def format_help(self):
        return rewrite(super().format_help())

    def format_usage(self):
        return rewrite(super().format_usage())

    def error(self, message):
        super().error(rewrite(message))


def main():
    clean_env_vars()
    brand = get_brand()
    # Before anything reads the environment: a partner's <PREFIX>NAME variables become ACCUKNOX_NAME.
    apply_env_aliases(brand=brand)
    print_banner()

    parser = BrandedArgumentParser(prog=brand.command_name, description="ASPM CLI Tool")
    parser.add_argument('--version', action='version', version=f"%(prog)s v{get_version()}")

    subparsers = parser.add_subparsers(dest="command", help="Available commands")

    # Register all commands from the registry. Preview commands stay usable but are left out of
    # --help unless ACCUKNOX_PREVIEW=true (argparse lists a sub-command only when given help=).
    visible = []
    for cmd_name, cmd_class in command_registry.items():
        if not brand.allows_command(cmd_name):
            continue
        cmd_instance = cmd_class()
        if getattr(cmd_instance, "preview", False) and not preview_enabled():
            cmd_parser = subparsers.add_parser(cmd_name)
        else:
            cmd_parser = subparsers.add_parser(cmd_name, help=cmd_instance.help_text)
            visible.append(cmd_name)
        cmd_instance.configure_parser(cmd_parser)
    subparsers.metavar = "{" + ",".join(visible) + "}"

    args = parser.parse_args()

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