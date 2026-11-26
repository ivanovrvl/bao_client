"""Command-line tools (bao-login, bao-kv-read, ...).

python -m bao <command> [options] - run without installing.
"""
import importlib
import sys

COMMANDS = {
    "login": "login",
    "logout": "logout",
    "token": "token",
    "kv-read": "kv_read",
    "kv-list": "kv_list",
    "totp-token": "totp_token",
    "totp-qrcode": "totp_qrcode",
    "totp-delete": "totp_delete",
}


def main():
    if len(sys.argv) < 2 or sys.argv[1] not in COMMANDS:
        sys.exit("Usage: python -m bao <command> [options]\nCommands: " + ", ".join(COMMANDS))
    command = sys.argv.pop(1)
    sys.argv[0] = f"bao-{command}"
    importlib.import_module(f".{COMMANDS[command]}", __package__).cli()

