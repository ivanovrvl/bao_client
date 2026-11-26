"""
Deletes the TOTP secret of a userpass user
Arguments: <token> <username>
"""

import sys

from .. import utils as bao_utils
from ..utils import run


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if len(argv) != 2:
        sys.exit("Usage: bao-totp-delete <token> <username>")
    token, user_name = argv

    bao_utils.set_token(token)
    mfa_key = bao_utils.get_totp_key(alias_name=user_name, alias_mount_accessor="auth_userpass_aa2cacfc")
    bao_utils.totp_token_destroy(mfa_key)


def cli():
    run(main)


if __name__ == "__main__":
    cli()
