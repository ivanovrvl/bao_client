"""Creates a new (child) OpenBao token from the token saved by bao-login.

The new token is printed to stdout. When run without options, values are asked
interactively (prompts go to stderr); unset ttl/policies are inherited from the current token.

Examples:
  bao-token
  bao-token --ttl 1h
  bao-token --ttl 30m --max-ttl 2h --renewable -p my-policy
"""
import argparse
import sys

from .. import utils as bao_utils
from ..utils import run


def add_token_args(parser: argparse.ArgumentParser, ttl: str = None, max_ttl: str = None,
                   renewable: bool = None):
    """Adds token options to parser; ttl/max_ttl/renewable - default values."""
    parser.add_argument("--ttl", default=ttl,
                        help="token lifetime, e.g. 30m, 1h" + (f" (default {ttl})" if ttl else ""))
    parser.add_argument("--max-ttl", default=max_ttl,
                        help="maximum lifetime including renewals (explicit_max_ttl)"
                             + (f" (default {max_ttl})" if max_ttl else ""))
    parser.add_argument("--renewable", action=argparse.BooleanOptionalAction, default=renewable,
                        help="whether the token can be renewed"
                             + ("" if renewable is None else f" (default {'yes' if renewable else 'no'})"))


def token_options(args: argparse.Namespace) -> dict:
    """Token options from parsed arguments (to pass to issue_token)."""
    return {"ttl": args.ttl, "max_ttl": args.max_ttl, "renewable": args.renewable}


def issue_token(ttl: str = None, max_ttl: str = None, renewable: bool = None, policies: list = None,
                display_name: str = None, meta: dict = None) -> str:
    """Creates a token via auth/token/create using bao_utils.get_token(). None - do not send."""
    req = {}
    if policies:
        req["policies"] = list(policies)
    if ttl:
        req["ttl"] = ttl
    if max_ttl:
        req["explicit_max_ttl"] = max_ttl
    if renewable is not None:
        req["renewable"] = renewable
    if display_name:
        req["display_name"] = display_name
    if meta:
        req["meta"] = meta
    return bao_utils.token_create(req)


def _ask(prompt: str) -> str:
    """Reads a line from stdin; the prompt goes to stderr so that stdout contains only the token."""
    print(prompt, end="", file=sys.stderr, flush=True)
    line = sys.stdin.readline()
    if not line:
        raise KeyboardInterrupt
    return line.strip()


def _ask_bool(prompt: str):
    """Yes/no question; empty answer - None (do not set)."""
    while True:
        answer = _ask(prompt).lower()
        if not answer:
            return None
        if answer in ("y", "yes"):
            return True
        if answer in ("n", "no"):
            return False
        print("Enter y/n or leave empty", file=sys.stderr)


def ask_args(args: argparse.Namespace):
    """Fills in token options interactively. Empty input - inherit from the current token."""
    print("New token options (Enter - inherit from the current one):", file=sys.stderr)
    args.ttl = _ask("Lifetime (ttl), e.g. 30m, 1h: ") or None
    args.max_ttl = _ask("Maximum lifetime (max-ttl): ") or None
    args.renewable = _ask_bool("Renewable? [y/n]: ")
    policies = _ask("Comma-separated policies: ")
    args.policies = [p.strip() for p in policies.split(",") if p.strip()] or None
    args.display_name = _ask("Display name: ") or None


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Creates a new OpenBao token from the one saved by bao-login. "
                    "Without options, values are asked interactively.")
    add_token_args(parser)
    parser.add_argument("-p", "--policy", action="append", dest="policies", metavar="POLICY",
                        help="policy for the new token (can be repeated); defaults to the current token's policies")
    parser.add_argument("-n", "--display-name", help="token display name")
    if argv is None:
        argv = sys.argv[1:]
    args = parser.parse_args(argv)

    if not argv:
        ask_args(args)
    print(issue_token(policies=args.policies, display_name=args.display_name, **token_options(args)))


def cli():
    run(main)


if __name__ == "__main__":
    cli()
