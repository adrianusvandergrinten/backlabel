#!/usr/bin/env python3
"""Structural validation only; never grants operational authority."""
import argparse
import json
import sys
from pathlib import Path

from jsonschema import Draft202012Validator, FormatChecker
from referencing import Registry, Resource

NAMES = ("instance", "execution", "authorization", "verification",
         "identity", "identity-registry")
ROOT = Path(__file__).resolve().parent.parent / "schemas"


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON member")
        result[key] = value
    return result


def reject_constant(value):
    raise ValueError("Non-standard JSON constant")


def load(path):
    with path.open(encoding="utf-8") as stream:
        return json.load(stream, object_pairs_hook=unique_object,
                         parse_constant=reject_constant)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("schema", choices=NAMES)
    parser.add_argument("record", type=Path)
    args = parser.parse_args()
    try:
        schemas = {name: load(ROOT / (name + ".schema.json")) for name in NAMES}
        registry = Registry()
        for name, schema in schemas.items():
            Draft202012Validator.check_schema(schema)
            registry = registry.with_resource(name + ".schema.json",
                                              Resource.from_contents(schema))
        checker = FormatChecker()
        for fmt in ("uuid", "date-time"):
            if fmt not in checker.checkers or checker.conforms("invalid", fmt):
                raise ValueError("Required format checker unavailable")
        validator = Draft202012Validator(schemas[args.schema],
                                         registry=registry,
                                         format_checker=checker)
        if not validator.is_valid(load(args.record)):
            print("FAIL: record does not conform to schema", file=sys.stderr)
            return 1
    except Exception as exc:
        print("FAIL: validation unavailable (" + type(exc).__name__ + ")",
              file=sys.stderr)
        return 1
    print("PASS: structural validation only")
    return 0


if __name__ == "__main__":
    sys.exit(main())
