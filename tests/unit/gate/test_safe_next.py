"""Table-driven tests for the Gate redirect allow-list."""
from __future__ import annotations

import pytest


@pytest.mark.parametrize(
    ("nxt", "expected"),
    [
        (None, "/labs/"),
        ("", "/labs/"),
        ("/lab1/", "/lab1/"),
        ("/labs/?lang=id", "/labs/?lang=id"),
        ("/gate/admin", "/gate/admin"),
        ("lab1/", "/labs/"),
        ("https://evil.example/", "/labs/"),
        ("//evil.example/", "/labs/"),
        ("///evil.example/", "/labs/"),
        (" /lab1/", "/labs/"),
    ],
)
def test_safe_next_allows_only_local_paths(gate, nxt, expected):
    assert gate.safe_next(nxt) == expected


def test_safe_next_keeps_plain_local_path(gate):
    assert gate.safe_next("/lab3/dashboard?x=1") == "/lab3/dashboard?x=1"


@pytest.mark.xfail(
    strict=False,
    reason="known hardening gap: backslash paths pass the startswith('/') check",
)
def test_safe_next_rejects_backslash_open_redirect(gate):
    # Browsers may interpret /\evil.example as protocol-relative.
    assert gate.safe_next("/\\evil.example") == "/labs/"


@pytest.mark.xfail(
    strict=False,
    reason="known hardening gap: encoded protocol-relative paths are not decoded",
)
def test_safe_next_rejects_encoded_protocol_relative_path(gate):
    assert gate.safe_next("/%2F%2Fevil.example") == "/labs/"
