"""Outbound-HTTP stubs so unit/integration tests never make real requests."""
from __future__ import annotations

import re
from contextlib import contextmanager
from typing import Iterator

import responses


@contextmanager
def stub_get(
    body: str = "",
    *,
    status: int = 200,
    url: str | None = None,
    content_type: str = "text/plain",
) -> Iterator[responses.RequestsMock]:
    """Stub `requests.get` for the duration of the context.

    If `url` is omitted, every http(s) URL is matched.  SSRF tests should pass
    an explicit URL so an unexpected destination fails loudly.
    """
    with responses.RequestsMock(assert_all_requests_are_fired=False) as rsps:
        match = url if url is not None else re.compile(r"^https?://")
        rsps.add(responses.GET, match, body=body, status=status, content_type=content_type)
        yield rsps


@contextmanager
def stub_get_sequence(bodies: list[str], *, status: int = 200) -> Iterator[responses.RequestsMock]:
    """Stub successive GETs (useful for retry/timeout-shaped tests)."""
    with responses.RequestsMock(assert_all_requests_are_fired=False) as rsps:
        for body in bodies:
            rsps.add(responses.GET, re.compile(r"^https?://"), body=body, status=status)
        yield rsps
