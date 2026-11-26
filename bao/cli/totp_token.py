"""
Issues a token allowed to create TOTP secrets ('totp creator' policy)
Uses the token saved by bao-login (session keyring on Linux, BAO_TOKEN on Windows)
Token options (--ttl, --max-ttl, --renewable) - same as bao-token
"""

import argparse
import sys

from . import token as bao_token
from .. import utils as bao_utils
from ..utils import run


def main(argv=None):
    parser = argparse.ArgumentParser(description="Issues a token allowed to create TOTP secrets")
    bao_token.add_token_args(parser, ttl="10m", max_ttl="10m", renewable=False)
    args = parser.parse_args(argv)

    print(bao_token.issue_token(policies=["totp creator"], display_name="totp creator",
                                **bao_token.token_options(args)))


def cli():
    run(main)


if __name__ == "__main__":
    cli()
