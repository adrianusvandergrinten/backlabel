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


def structural_validator(name):
    schemas = {key: load(ROOT / (key + ".schema.json")) for key in NAMES}
    registry = Registry()
    for key, schema in schemas.items():
        Draft202012Validator.check_schema(schema)
        registry = registry.with_resource(key + ".schema.json", Resource.from_contents(schema))
    checker = FormatChecker()
    for fmt, valid in (("uuid", "123e4567-e89b-12d3-a456-426614174000"),
                       ("date-time", "2026-01-01T00:00:00Z"),
                       ("uri", "https://example.invalid/")):
        if (fmt not in checker.checkers or not checker.conforms(valid, fmt)
                or checker.conforms("invalid", fmt)):
            raise ValueError("Required format checker unavailable: " + fmt)
    return Draft202012Validator(schemas[name], registry=registry, format_checker=checker)


def validate_record(name, record):
    if not structural_validator(name).is_valid(record):
        raise ValueError("structural_" + name)
    return record


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("schema", choices=NAMES)
    parser.add_argument("record", type=Path)
    args = parser.parse_args()
    try:
        if not structural_validator(args.schema).is_valid(load(args.record)):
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
