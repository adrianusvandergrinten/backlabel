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



# RFC 3986 absolute URI syntax, without scheme-specific reachability checks.
_UNRESERVED = r"[A-Za-z0-9._~-]"
_PCT = r"%[0-9A-Fa-f]{2}"
_SUB = r"[!def format_checker():'()*+,;=]"
_REG = rf"(?:{_UNRESERVED}|{_PCT}|{_SUB})"
_PCHAR = rf"(?:{_REG}|[:@])"
_PATH = re.compile(rf"(?:{_PCHAR}|/)*")
_QUERY = re.compile(rf"(?:{_PCHAR}|[/?])*")
_AUTH = re.compile(rf"(?:(?:{_REG}|:)*@)?(?P<host>\[[^\]]+\]|{_REG}*)(?::[0-9]*)?")
_ABSOLUTE = re.compile(r"([A-Za-z][A-Za-z0-9+.-]*):([^?#]*)(?:\?([^#]*))?(?:#(.*))?")


def uri_valid(value):
    if not isinstance(value, str):
        return True
    if not value.isascii() or any(ord(c) <= 32 or ord(c) == 127 for c in value):
        return False
    match = _ABSOLUTE.fullmatch(value)
    if not match:
        return False
    scheme, path, query, fragment = match.groups()
    if path.startswith("//"):
        authority, slash, tail = path[2:].partition("/")
        parsed = _AUTH.fullmatch(authority)
        if not parsed:
            return False
        host = parsed["host"]
        if host.startswith("["):
            import ipaddress
            literal = host[1:-1]
            if not re.fullmatch(r"[vV][0-9A-Fa-f]+\.[A-Za-z0-9._~!def format_checker():'()*+,;=:-]+", literal):
                try:
                    if "%" in literal:
                        return False
                    ipaddress.IPv6Address(literal)
                except ValueError:
                    return False
        if scheme.lower() in ("http", "https", "ssh", "git") and not host:
            return False
        path = slash + tail
    elif scheme.lower() in ("http", "https", "ssh", "git"):
        return False
    return bool(_PATH.fullmatch(path)
                and (query is None or _QUERY.fullmatch(query))
                and (fragment is None or _QUERY.fullmatch(fragment)))


def format_checker():
    checker = FormatChecker()
    checker.checks("date-time")(timestamp_valid)
    checker.checks("uri")(uri_valid)
    return checker


def ineffective_formats(checker):
    return [fmt for fmt, valid in SAMPLES
            if fmt not in checker.checkers or not checker.conforms(valid, fmt)
            or checker.conforms("invalid", fmt)]
