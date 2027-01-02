#!/usr/bin/env python3
"""Local timestamp profile: strict RFC 3339 subset, no extra dependency."""
import re
from datetime import datetime, timezone

from jsonschema import FormatChecker

# Reject leap seconds, unknown local offset and precision beyond microseconds:
# these cannot be represented faithfully by the execution datetime model.
PATTERN = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}[Tt]"
    r"(?:[01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]"
    r"(?:\.[0-9]{1,6})?(?:[Zz]|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])"
)
SAMPLES = (
    ("uuid", "123e4567-e89b-12d3-a456-426614174000"),
    ("date-time", "2026-01-01T00:00:00Z"),
    ("uri", "https://example.invalid/repository"),
)


def parse_timestamp(value):
    if not isinstance(value, str) or not PATTERN.fullmatch(value) or value.endswith("-00:00"):
        raise ValueError("timestamp_profile")
    # Normalize only the RFC-permitted lowercase separators.
    result = datetime.fromisoformat(value.upper())
    # Reject offsets that would overflow the supported UTC calendar.
    return result.astimezone(timezone.utc)


def timestamp_valid(value):
    if not isinstance(value, str):
        return True  # JSON Schema type validation handles non-strings.
    try:
        parse_timestamp(value)
    except (ValueError, OverflowError):
        return False
    return True


def format_checker():
    checker = FormatChecker()
    checker.checks("date-time")(timestamp_valid)
    return checker


def ineffective_formats(checker):
    return [fmt for fmt, valid in SAMPLES
            if fmt not in checker.checkers or not checker.conforms(valid, fmt)
            or checker.conforms("invalid", fmt)]
