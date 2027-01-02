#!/usr/bin/env python3
"""Timestamp profile boundary tests; not full RFC 3339 conformance."""
import unittest
from datetime import timezone
from jsonschema import Draft202012Validator
from formats import format_checker, ineffective_formats, parse_timestamp


class FormatTests(unittest.TestCase):
    def setUp(self):
        self.validator = Draft202012Validator(
            {"type": "string", "format": "date-time"}, format_checker=format_checker())

    def test_capabilities(self):
        self.assertEqual(ineffective_formats(format_checker()), [])

    def test_valid(self):
        for value in ("2024-02-29T23:59:59Z", "2000-02-29t00:00:00z",
                      "2026-01-01T00:00:00.123456+05:30",
                      "2026-01-01T00:00:00.1-04:00",
                      "2026-01-01T00:00:00+00:00"):
            with self.subTest(value=value):
                self.assertTrue(self.validator.is_valid(value))
                self.assertEqual(parse_timestamp(value).tzinfo, timezone.utc)

    def test_calendar(self):
        for value in ("1900-02-29T00:00:00Z", "2026-02-29T00:00:00Z",
                      "2026-04-31T00:00:00Z", "0000-01-01T00:00:00Z",
                      "2026-13-01T00:00:00Z", "2026-01-00T00:00:00Z"):
            with self.subTest(value=value):
                self.assertFalse(self.validator.is_valid(value))

    def test_clock(self):
        for value in ("2026-01-01T24:00:00Z", "2026-01-01T00:60:00Z",
                      "2026-01-01T00:00:61Z", "2016-12-31T23:59:60Z"):
            with self.subTest(value=value):
                self.assertFalse(self.validator.is_valid(value))

    def test_offsets(self):
        for value in ("2026-01-01T00:00:00+24:00", "2026-01-01T00:00:00+01:60",
                      "2026-01-01T00:00:00+0100", "2026-01-01T00:00:00-00:00",
                      "0001-01-01T00:00:00+01:00", "9999-12-31T23:59:59-01:00"):
            with self.subTest(value=value):
                self.assertFalse(self.validator.is_valid(value))

    def test_syntax(self):
        for value in ("2026-01-01 00:00:00Z", "20260101T000000Z",
                      "2026-01-01T00:00Z", "2026-01-01T00:00:00",
                      "2026-01-01T00:00:00.Z", "2026-01-01T00:00:00.1234567Z",
                      "2026-01-01T00:00:00,1Z", "2026-01-01T00:00:00Z\n",
                      "２０２６-01-01T00:00:00Z", None, 123):
            with self.subTest(value=value):
                self.assertFalse(self.validator.is_valid(value))

    def test_uri_valid(self):
        validator = Draft202012Validator({"type": "string", "format": "uri"},
                                         format_checker=format_checker())
        for value in ("https://example.invalid/repo.git", "ssh://git@example.invalid:22/repo",
                      "file:///srv/repo", "urn:example:repository", "git://[::1]/repo",
                      "https://example.invalid/a%20b?q=x/y#part", "x://[v1.a:b]/",
                      "https://host:443/repo", "https://host/a$b&c",
                      "x://[v1.$&]/", "ssh://user:pass@host:22/repo"):
            with self.subTest(value=value):
                self.assertTrue(validator.is_valid(value))

    def test_uri_invalid(self):
        validator = Draft202012Validator({"type": "string", "format": "uri"},
                                         format_checker=format_checker())
        for value in ("invalid", "/relative/path", "1x:abc", "https://",
                      "https:/repo", "https://host:abc/repo", "https://[bad]/",
                      "https://[fe80::1%25eth0]/", "https://host/a%2",
                      "https://host/a%GG", "https://host/a b", "https://host/é",
                      "https://host/a\\b", "https://host/#a#b", "x:a\n", None,
                      "https://host:12abc/repo", "https://host:22:33/repo",
                      "https://[::1]:abc/repo", "https://host/a(b):c@d|e"):
            with self.subTest(value=value):
                self.assertFalse(validator.is_valid(value))

    def test_instant_equivalence(self):
        self.assertEqual(parse_timestamp("2026-01-01T05:30:00+05:30"),
                         parse_timestamp("2026-01-01T00:00:00Z"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
