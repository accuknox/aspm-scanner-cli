import argparse
import re
import unittest

from aspm_cli.cli import SECRET_OPTIONS
from aspm_cli.commands import command_registry

SECRET_NAME = re.compile(r"token|password|secret|api-key", re.I)
NOT_SECRET = {"--api-token-field", "--totp-period", "--totp-digits",  # settings, no secret value
              "--secret-command", "--secret-engine"}


def all_options(parser):
    for action in parser._actions:
        yield from ((opt, action.dest) for opt in action.option_strings)
        if isinstance(action, argparse._SubParsersAction):
            for sub in action.choices.values():
                yield from all_options(sub)


class SecretOptionsTests(unittest.TestCase):
    def test_every_secret_option_warns(self):
        parser = argparse.ArgumentParser()
        subparsers = parser.add_subparsers()
        for name, cls in command_registry.items():
            cls().configure_parser(subparsers.add_parser(name))
        missing = sorted({opt for opt, dest in all_options(parser)
                          if SECRET_NAME.search(opt) and opt not in NOT_SECRET and dest not in SECRET_OPTIONS})
        self.assertEqual(missing, [], "add these to SECRET_OPTIONS in aspm_cli/cli.py")
