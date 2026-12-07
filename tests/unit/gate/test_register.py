"""Gate self-registration (/register) unit tests."""
from __future__ import annotations

import pytest
from werkzeug.security import check_password_hash

from tests.support.data import count_rows, fetch_one


def test_login_page_links_to_register(gate_client):
    response = gate_client.get("/login")

    assert response.status_code == 200
    assert b"/register" in response.data
    assert b"Create an account" in response.data


def test_register_page_renders(gate_client):
    response = gate_client.get("/register")

    assert response.status_code == 200
    assert b"Create account" in response.data


def test_valid_registration_creates_user_and_autologins(gate, gate_client):
    response = gate_client.post(
        "/register",
        data={"username": "alice_01", "password": "secret-password"},
    )

    assert response.status_code == 302
    assert response.headers["Location"] == "/"

    row = fetch_one(gate, "SELECT username, pw_hash FROM users WHERE username = ?", ("alice_01",))
    assert row is not None
    assert check_password_hash(row["pw_hash"], "secret-password")

    with gate_client.session_transaction() as sess:
        assert sess["user"] == "alice_01"

    validate = gate_client.get("/validate")
    assert validate.status_code == 200
    assert validate.headers["X-User"] == "alice_01"


def test_registration_preserves_local_next_and_rejects_external(gate_client):
    resp_local = gate_client.post(
        "/register?next=/lab1/",
        data={"username": "bob_local", "password": "secret-password"},
    )
    assert resp_local.status_code == 302
    assert resp_local.headers["Location"] == "/lab1/"

    resp_ext = gate_client.post(
        "/register?next=https://evil.example/",
        data={"username": "bob_ext", "password": "secret-password"},
    )
    assert resp_ext.status_code == 302
    assert resp_ext.headers["Location"] == "/"


def test_registration_rejects_duplicate_username_case_insensitive(gate, gate_client):
    # Seeded user is 'siswa'; both exact and different-case must be rejected.
    for candidate in (gate.SEED_USER, gate.SEED_USER.upper()):
        response = gate_client.post(
            "/register",
            data={"username": candidate, "password": "another-password"},
        )
        assert response.status_code == 200
        assert b"already taken" in response.data
        with gate_client.session_transaction() as sess:
            assert "user" not in sess


@pytest.mark.parametrize("bad_username", ["ab", "a" * 25, "bad-user", "has space", "user!name"])
def test_registration_rejects_invalid_username(gate, gate_client, bad_username):
    before = count_rows(gate, "users")
    response = gate_client.post(
        "/register",
        data={"username": bad_username, "password": "valid-password"},
    )

    assert response.status_code == 200
    assert b"3\xe2\x80\x9324 characters" in response.data
    assert count_rows(gate, "users") == before
    with gate_client.session_transaction() as sess:
        assert "user" not in sess


def test_registration_rejects_short_password(gate, gate_client):
    before = count_rows(gate, "users")
    response = gate_client.post(
        "/register",
        data={"username": "charlie", "password": "12345"},
    )

    assert response.status_code == 200
    assert b"at least 6 characters" in response.data
    assert count_rows(gate, "users") == before
    with gate_client.session_transaction() as sess:
        assert "user" not in sess


def test_registration_enforces_account_cap(gate, gate_client, monkeypatch):
    monkeypatch.setattr(gate, "MAX_USERS", 1)
    response = gate_client.post(
        "/register",
        data={"username": "capped_user", "password": "valid-password"},
    )

    assert response.status_code == 200
    assert b"Registration limit reached" in response.data
    assert count_rows(gate, "users") == 1


def test_registration_redirect_does_not_leak_internal_port(gate_client):
    response = gate_client.post(
        "/register",
        data={"username": "proxy_user", "password": "valid-password"},
        headers={
            "Host": "rpl-owasp-lab-production.up.railway.app:8080",
            "X-Forwarded-Proto": "https",
            "X-Forwarded-Port": "443",
            "X-Forwarded-Host": "rpl-owasp-lab-production.up.railway.app",
            "X-Forwarded-Prefix": "/gate",
        },
    )

    assert response.status_code == 302
    assert response.headers["Location"] == "/"
    assert ":8080" not in response.headers["Location"]
