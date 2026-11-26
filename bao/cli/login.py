"""Interactive login to OpenBao (https://vault.internal).

Authentication methods:
  0 - token    : check an existing token (auth/token/lookup-self)
  1 - userpass : log in with username/password, with TOTP if required (sys/mfa/validate)

On success the token is saved:
  Linux   - in the kernel session keyring (keyctl) bound to the SSH session,
            with a lifetime equal to the token TTL (see bao/keyring.py);
  Windows - in the BAO_TOKEN user environment variable (setx).
Token read/write - bao.utils.save_token/load_token.

Without options the method is asked interactively. Examples:
  bao-login -m token
  bao-login -m userpass -u admin
  bao-login -u admin            (-u implies userpass)
The password and token are not accepted on the command line (they are visible in the process list).
"""
import argparse
import getpass

from ..utils import check_token_storage, load_token, print_token_info, run, save_token, token_lookup, userpass_login


def ask_totp(name: str) -> str:
    return input(f"Enter TOTP code ({name}): ").strip()


METHODS = {"0": "token", "1": "userpass"}


def parse_args(argv=None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Log in to OpenBao and save the token")
    parser.add_argument("-m", "--method", choices=["token", "userpass", *METHODS],
                        help="authentication method (0 - token, 1 - userpass); asked by default")
    parser.add_argument("-u", "--user", help="username for userpass (implies -m userpass)")
    parser.add_argument("--mount", default="userpass", help="userpass mount path (default userpass)")
    args = parser.parse_args(argv)
    args.method = METHODS.get(args.method, args.method)
    if args.user:
        if args.method == "token":
            parser.error("-u/--user is only used with -m userpass")
        args.method = "userpass"
    return args


def ask_method() -> str:
    print("Choose an authentication method:")
    print("  0 - token")
    print("  1 - userpass")
    choice = input("> ").strip()
    method = METHODS.get(choice, choice)
    if method not in METHODS.values():
        raise Exception(f"Unknown option: {choice!r}")
    return method


def main(argv=None):
    args = parse_args(argv)
    check_token_storage()  # before asking for the password: is there somewhere to save the token
    method = args.method or ask_method()

    if method == "token":
        current = load_token()
        prompt = "Token" + (" [Enter - use the saved one]" if current else "") + ": "
        token = getpass.getpass(prompt).strip() or current
        if not token:
            raise Exception("Token not specified")
    else:
        username = args.user
        if not username:
            default_user = getpass.getuser()
            username = input(f"User [{default_user}]: ").strip() or default_user
        password = getpass.getpass("Password: ")
        token = userpass_login(username, password, mount=args.mount, totp=ask_totp)

    info = token_lookup(token)
    print_token_info(info)
    save_token(token, int(info.get("ttl") or 0))


def cli():
    run(main)


if __name__ == "__main__":
    cli()
