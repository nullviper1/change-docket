"""Validate exported findings with the pinned OASIS SARIF 2.1.0 schema."""

import argparse
import hashlib
import json
from pathlib import Path

import jsonschema_rs

HASH = "c3b4bb2d6093897483348925aaa73af03b3e3f4bd4ca38cef26dcb4212a2682e"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("schema", type=Path)
    parser.add_argument("reports", nargs="+", type=Path)
    args = parser.parse_args()
    raw = args.schema.read_bytes()
    if hashlib.sha256(raw).hexdigest() != HASH:
        raise ValueError("Unexpected SARIF schema checksum")
    checker = jsonschema_rs.Draft4Validator(json.loads(raw), validate_formats=True)
    if checker.is_valid({"runs": []}):
        raise RuntimeError("Invalid negative control")
    for path in args.reports:
        checker.validate(json.loads(path.read_bytes()))
        print("SARIF 2.1.0 schema passed", path.name)


if __name__ == "__main__":
    main()
