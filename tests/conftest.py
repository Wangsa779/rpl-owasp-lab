"""Shared pytest fixtures and path-based marker assignment."""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tests.support.lab_loader import load_lab  # noqa: E402
from tests.support.live_server import LiveServer  # noqa: E402

_GROUPS = {"unit", "integration", "e2e", "security"}


def pytest_collection_modifyitems(config, items):
    for item in items:
        rel = Path(str(item.path)).resolve().relative_to(ROOT)
        if "tests" not in rel.parts:
            continue
        group = rel.parts[rel.parts.index("tests") + 1]
        if group in _GROUPS:
            item.add_marker(getattr(pytest.mark, group))


@pytest.fixture
def gate(tmp_path, monkeypatch):
    """Fresh Gate app + DB in a temp data directory."""
    with load_lab("gate", tmp_path, monkeypatch) as mod:
        mod.app.config.update(TESTING=True, PROPAGATE_EXCEPTIONS=False)
        yield mod


@pytest.fixture
def gate_client(gate):
    return gate.app.test_client()


@pytest.fixture
def scoreboard(tmp_path, monkeypatch):
    """Fresh Scoreboard app + solves DB in a temp data directory."""
    with load_lab("scoreboard", tmp_path, monkeypatch) as mod:
        mod.app.config.update(TESTING=True, PROPAGATE_EXCEPTIONS=False)
        yield mod


@pytest.fixture
def scoreboard_client(scoreboard):
    return scoreboard.app.test_client()


@pytest.fixture
def live_server():
    """Factory fixture: `server = live_server(app)`; stopped at teardown."""
    servers: list[LiveServer] = []

    def _start(app):
        server = LiveServer(app).start()
        servers.append(server)
        return server

    yield _start
    for server in reversed(servers):
        server.stop()
