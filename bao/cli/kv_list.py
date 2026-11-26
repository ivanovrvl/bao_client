"""Shows the contents of an OpenBao KV store directory with secret metadata.

The path includes the mount point: <mount>[/<path>], e.g. secret or secret/app.
For a directory, the keys are listed; for KV v2 secrets - current version, number of versions,
modification time. If the path points to a KV v2 secret, its metadata and all versions are shown.
Requires the token saved by bao-login.

Examples:
  bao-kv-list secret
  bao-kv-list secret/app
  bao-kv-list secret/app/db      secret metadata and versions
  bao-kv-list secret/app -j      JSON
"""
import argparse
import json
import sys

from .. import utils as bao_utils
from ..utils import run


def fmt_time(t: str) -> str:
    """2024-01-02T03:04:05.123456789Z -> 2024-01-02 03:04:05; empty -> '-'."""
    if not t or t.startswith("0001-"):
        return "-"
    return t.replace("T", " ")[:19]


def print_table(header: list, rows: list):
    widths = [max(len(str(c)) for c in col) for col in zip(header, *rows)]
    for row in [header, *rows]:
        print("  ".join(str(c).ljust(w) for c, w in zip(row, widths)).rstrip())


def version_state(v: dict) -> str:
    if v.get("destroyed"):
        return "destroyed"
    if fmt_time(v.get("deletion_time")) != "-":
        return "deleted"
    return "active"


def print_dir(items: list):
    rows = []
    for it in items:
        md = it["metadata"]
        if md is None:
            rows.append([it["key"], "-", "-", "-", "-"])
            continue
        current = md.get("versions", {}).get(str(md.get("current_version")), {})
        rows.append([it["key"], md.get("current_version", "-"), len(md.get("versions", {})),
                     version_state(current), fmt_time(md.get("updated_time"))])
    print_table(["KEY", "VERSION", "VERSIONS", "STATE", "UPDATED"], rows)


def print_secret(md: dict):
    skip = {"versions", "custom_metadata"}
    keys = [k for k in sorted(md) if k not in skip]
    width = max(map(len, keys + ["custom_metadata"]), default=0)
    for k in keys:
        v = md[k]
        print(f"{k:<{width}} : {fmt_time(v) if k.endswith('_time') else ('-' if v in (None, '') else v)}")
    custom = md.get("custom_metadata") or {}
    print(f"{'custom_metadata':<{width}} : "
          + (", ".join(f"{k}={v}" for k, v in custom.items()) if custom else "-"))
    print()
    rows = [[n, version_state(v), fmt_time(v.get("created_time")), fmt_time(v.get("deletion_time"))]
            for n, v in sorted(md.get("versions", {}).items(), key=lambda x: int(x[0]))]
    print_table(["VERSION", "STATE", "CREATED", "DELETED"], rows)


def main(argv=None):
    parser = argparse.ArgumentParser(description="OpenBao KV store directory contents with metadata")
    parser.add_argument("path", help="path: <mount>[/<path>], e.g. secret/app")
    parser.add_argument("-j", "--json", action="store_true", help="output the result as JSON")
    args = parser.parse_args(argv)

    mount_path, kv_version, rel = bao_utils.kv_mount(args.path)
    items = bao_utils.kv_list(args.path)

    if items:
        if args.json:
            print(json.dumps(items, ensure_ascii=False, indent=2))
        else:
            print_dir(items)
        return

    # the directory is empty or not a directory - the path may point to a secret
    if kv_version == "2" and rel:
        md = bao_utils.kv_metadata(args.path)
        if args.json:
            print(json.dumps(md, ensure_ascii=False, indent=2))
        else:
            print_secret(md)
        return
    raise Exception(f"Nothing found: {args.path}")


def cli():
    run(main)


if __name__ == "__main__":
    cli()
