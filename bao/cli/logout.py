"""Revokes an OpenBao token (https://vault.internal).

Takes the token saved by bao-login (Linux - session keyring, Windows -
BAO_TOKEN), or asks for it. Revokes the token via auth/token/revoke-self
and deletes the saved copy.
"""
import getpass

from ..utils import clear_token, load_token, print_token_info, run, token_lookup, token_revoke


def main():
    token = load_token()
    if not token:
        token = getpass.getpass("Token: ").strip()
        if not token:
            raise Exception("Token not specified")

    try:
        info = token_lookup(token)
    except Exception as e:
        # the token is already invalid - nothing to revoke, just delete the saved copy
        print(e)
        clear_token()
        return

    print_token_info(info)
    token_revoke(token)
    print("Token revoked.")
    clear_token()


def cli():
    run(main)


if __name__ == "__main__":
    cli()
