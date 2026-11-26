"""
Creates a TOTP secret and prints a QR code for a userpass authenticator to the console
Does not work on Windows, but saving to SVG can be uncommented
Uses the token saved by bao-login (session keyring on Linux, BAO_TOKEN on Windows)
Arguments: <username>
"""

import sys

from .. import utils as bao_utils
from ..utils import run


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if len(argv) != 1:
        sys.exit("Usage: bao-totp-qrcode <username>")
    user_name = argv[0]

    mfa_key = bao_utils.get_totp_key(alias_name=user_name, alias_mount_accessor="auth_userpass_aa2cacfc")

    #bao_utils.totp_token_destroy(mfa_key)
    qr = bao_utils.totp_token_create(mfa_key, account_name=user_name)

    #qr.svg("qrcode.svg", scale=8)
    print(qr)
    print(qr.terminal(quiet_zone=1))


def cli():
    run(main)


if __name__ == "__main__":
    cli()
