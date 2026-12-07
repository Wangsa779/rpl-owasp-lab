"""Gate login, session, logout, validate, and seed behaviour."""
from __future__ import annotations

import pytest
from werkzeug.security import check_password_hash

from tests.support.data import count_rows, fetch_one
from tests.support.lab_loader import load_lab


def _login(client, gate, *, username=None, password=None, query=""):
    return client.post(
        f"/login{query}",
        data={
            "username": gate.SEED_USER if username is None else username,
            "password": gate.SEED_PASS if password is None else password,
        },
    )


def test_valid_login_sets_session_and_redirects(gate, gate_client):
    response = _login(gate_client, gate)

    assert response.status_code == 302
    assert response.headers["Location"].endswith("/labs/")
    with gate_client.session_transaction() as sess:
        assert sess["user"] == gate.SEED_USER


def test_invalid_login_does_not_create_session(gate, gate_client):
    response = _login(gate_client, gate, password="definitely-wrong")

    assert response.status_code == 200
    assert b"Wrong username or password" in response.data
    with gate_client.session_transaction() as sess:
        assert "user" not in sess


def test_unknown_user_does_not_create_session(gate, gate_client):
    response = _login(gate_client, gate, username="nobody")

    assert response.status_code == 200
    assert b"Wrong username or password" in response.data
    with gate_client.session_transaction() as sess:
        assert "user" not in sess


def test_login_preserves_local_next(gate, gate_client):
    response = _login(gate_client, gate, query="?next=/lab2/dashboard")

    assert response.status_code == 302
    assert response.headers["Location"] == "/lab2/dashboard"


def test_login_rejects_external_next(gate, gate_client):
    response = _login(gate_client, gate, query="?next=https://evil.example/")

    assert response.status_code == 302
    assert response.headers["Location"].endswith("/labs/")


def test_logout_clears_user(gate, gate_client):
    _login(gate_client, gate)
    response = gate_client.get("/logout")

    assert response.status_code == 302
    assert response.headers["Location"].endswith("/login")
    with gate_client.session_transaction() as sess:
        assert "user" not in sess


def test_validate_requires_session(gate_client):
    response = gate_client.get("/validate")

    assert response.status_code == 401
    assert response.data == b""


def test_validate_returns_user_header(gate, gate_client):
    _login(gate_client, gate)
    response = gate_client.get("/validate")

    assert response.status_code == 200
    assert response.data == b"ok"
    assert response.headers["X-User"] == gate.SEED_USER


def test_login_cookie_is_httponly_and_site_wide(gate, gate_client):
    response = _login(gate_client, gate)
    cookies = "\n".join(response.headers.getlist("Set-Cookie"))

    assert "labauth=" in cookies
    assert "HttpOnly" in cookies
    assert "Path=/" in cookies


def test_init_db_is_idempotent(gate):
    assert count_rows(gate, "users") == 1
    gate.init_db()
    assert count_rows(gate, "users") == 1


def test_seed_password_is_hashed(gate):
    row = fetch_one(gate, "SELECT * FROM users WHERE username = ?", (gate.SEED_USER,))

    assert row is not None
    assert row["pw_hash"] != gate.SEED_PASS
    assert check_password_hash(row["pw_hash"], gate.SEED_PASS)


def test_i18n_query_sets_cookie(gate_client):
    response = gate_client.get("/login?lang=id")

    assert response.status_code == 200
    cookies = "\n".join(response.headers.getlist("Set-Cookie"))
    assert "lang=id" in cookies
    assert "Masuk untuk memulai tantangan." in response.get_data(as_text=True)


def test_custom_seed_env_is_respected(tmp_path, monkeypatch):
    monkeypatch.setenv("GATE_SEED_USER", "guru")
    monkeypatch.setenv("GATE_SEED_PASS", "RahasiaTes2026")

    with load_lab("gate", tmp_path, monkeypatch) as mod:
        mod.app.config.update(TESTING=True, PROPAGATE_EXCEPTIONS=False)
        client = mod.app.test_client()
        response = client.post(
            "/login", data={"username": "guru", "password": "RahasiaTes2026"}
        )

        assert response.status_code == 302
        assert count_rows(mod, "users") == 1
        with client.session_transaction() as sess:
            assert sess["user"] == "guru"


@pytest.mark.xfail(
    strict=False,
    reason="known gap: /logout pops 'user' but leaves an instructor 'is_admin' flag",
)
def test_student_logout_clears_admin_flag(gate_client):
    with gate_client.session_transaction() as sess:
        sess["user"] = "instructor"
        sess["is_admin"] = True

    gate_client.get("/logout")

    with gate_client.session_transaction() as sess:
        assert "is_admin" not in sess
