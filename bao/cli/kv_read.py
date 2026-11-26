"""Reads a secret from the OpenBao KV store and prints it to stdout.

The path includes the mount point: <mount>/<path>, e.g. secret/app/db.
The KV version (1 or 2) is detected automatically. Requires the token saved by bao-login.

Examples:
  bao-kv-read secret/app/db                 key = value
  bao-kv-read secret/app/db -j              JSON
  bao-kv-read secret/app/db -f password     field value only (for scripts)
  bao-kv-read secret/app/db -v 3            version 3 (KV v2 only)
"""
import argparse
import json
import sys

from .. import utils as bao_utils
from ..utils import run


def main(argv=None):
    parser = argparse.ArgumentParser(description="Reads a secret from the OpenBao KV store")
    parser.add_argument("path", help="secret path: <mount>/<path>, e.g. secret/app/db")
    parser.add_argument("-v", "--version", type=int, help="secret version (KV v2 only); defaults to the current one")
    out = parser.add_mutually_exclusive_group()
    out.add_argument("-f", "--field", help="output only the value of this field")
    out.add_argument("-j", "--json", action="store_true", help="output the secret as JSON")
    args = parser.parse_args(argv)

    data = bao_utils.kv_read(args.path, version=args.version)

    if args.field:
        if args.field not in data:
            raise Exception(f"Field {args.field!r} not found; available: {', '.join(sorted(data)) or '-'}")
        value = data[args.field]
        print(value if isinstance(value, str) else json.dumps(value, ensure_ascii=False))
    elif args.json:
        print(json.dumps(data, ensure_ascii=False, indent=2))
    else:
        width = max(map(len, data), default=0)
        for k in sorted(data):
            v = data[k]
            print(f"{k:<{width}} = {v if isinstance(v, str) else json.dumps(v, ensure_ascii=False)}")


def cli():
    run(main)


if __name__ == "__main__":
    cli()
