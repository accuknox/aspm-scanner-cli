"""Warn when a secret is passed as a command-line flag instead of an environment variable.

Flags are visible to other programs on the machine (``ps``, ``/proc/<pid>/cmdline``) and are kept in shell
history and CI logs. The flags keep working; using one logs a warning that names the variable to set instead.
"""
import argparse

from aspm_cli.utils.logger import Logger


def warn_secret_on_command_line(given: str, env_var: str) -> None:
    Logger.get_logger().warning(
        f"{given} puts a secret on the command line, where other programs on this machine can read it and "
        f"shell history and CI logs can keep it. Set the {env_var} environment variable instead."
    )


class SecretOption(argparse.Action):
    """``store`` action for a secret flag that warns each time the flag is given.

    Use as ``parser.add_argument("--token", action=SecretOption, env_var="ACCUKNOX_TOKEN", help=...)``.
    """

    def __init__(self, option_strings, dest, env_var, **kwargs):
        super().__init__(option_strings, dest, **kwargs)
        self.env_var = env_var

    def __call__(self, parser, namespace, values, option_string=None):
        setattr(namespace, self.dest, values)
        warn_secret_on_command_line(option_string or self.option_strings[0], self.env_var)
