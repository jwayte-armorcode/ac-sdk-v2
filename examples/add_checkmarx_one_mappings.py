#!/usr/bin/env python3
"""Bulk-map Checkmarx One projects to ArmorCode groups/subgroups from a CSV.

CSV columns (header required): project_name, product_name, sub_product_name

Projects that are already mapped are skipped. Product and sub-product must
already exist. Always does a dry run first; pass --execute to create.

Usage:
    python examples/add_checkmarx_one_mappings.py mappings.csv            # dry run
    python examples/add_checkmarx_one_mappings.py mappings.csv --execute

Env file (default `env` in CWD): TENANT_URL + API_TOKEN (write-capable).
"""
import csv
import sys

from armorcode import ArmorCodeClient


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        sys.exit(2)
    execute = "--execute" in sys.argv
    with open(sys.argv[1], newline="", encoding="utf-8-sig") as f:
        rows = [(r["project_name"].strip(), r["product_name"].strip(),
                 r["sub_product_name"].strip()) for r in csv.DictReader(f)]

    ac = ArmorCodeClient.from_env("env")
    result = ac.add_checkmarx_one_mappings(rows, dry_run=not execute)

    print(f"rows: {len(rows)} | to create: {len(result['planned'])} | "
          f"already mapped: {len(result['skipped'])} | "
          f"unresolved: {len(result['unresolved'])}")
    for name, n in result["unresolved"]:
        print(f"  unresolved: {name!r} ({n} exact matches)")
    if execute:
        print(f"created: {result['created']}")
    else:
        print("DRY RUN - nothing created. Re-run with --execute.")


if __name__ == "__main__":
    main()
