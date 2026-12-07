"""Gate route + database integration tests."""
from __future__ import annotations

from werkzeug.security import check_password_hash

from tests.support.data import count_rows, fetch_one


def test_login_validate_logout_flow(gate, gate_client):
    assert gate_client.get("/validate").status_code == 401

    login = gate_client.post(
        "/login", data={"username": gate.SEED_USER, "password": gate.SEED_PASS}
    )
    assert login.status_code == 302

    validate = gate_client.get("/validate")
    assert validate.status_code == 200
    assert validate.headers["X-User"] == gate.SEED_USER

    logout = gate_client.get("/logout")
    assert logout.status_code == 302
    assert gate_client.get("/validate").status_code == 401


def test_login_stores_only_the_username_in_session(gate, gate_client):
    gate_client.post(
        "/login", data={"username": gate.SEED_USER, "password": gate.SEED_PASS}
    )

    with gate_client.session_transaction() as sess:
        assert dict(sess) == {"user": gate.SEED_USER}


def test_login_next_is_used_for_redirect(gate, gate_client):
    response = gate_client.post(
        "/login?next=/lab3/dashboard",
        data={"username": gate.SEED_USER, "password": gate.SEED_PASS},
    )

    assert response.status_code == 302
    assert response.headers["Location"] == "/lab3/dashboard"


def test_admin_add_and_delete_round_trip(gate, gate_client):
    admin = gate_client.post("/admin", data={"password": gate.ADMIN_PASSWORD})
    assert admin.status_code == 302

    gate_client.post(
        "/admin/add", data={"username": "integration-user", "password": "Pass1234"}
    )
    row = fetch_one(
        gate, "SELECT * FROM users WHERE username = ?", ("integration-user",)
    )
    assert row is not None
    assert check_password_hash(row["pw_hash"], "Pass1234")

    gate_client.post("/admin/delete", data={"username": "integration-user"})
    assert (
        fetch_one(gate, "SELECT * FROM users WHERE username = ?", ("integration-user",))
        is None
    )


def test_login_cookie_is_httponly(gate, gate_client):
    response = gate_client.post(
        "/login", data={"username": gate.SEED_USER, "password": gate.SEED_PASS}
    )
    cookies = "\n".join(response.headers.getlist("Set-Cookie"))

    assert "labauth=" in cookies
    assert "HttpOnly" in cookies
    assert "Path=/" in cookies


def test_i18n_cookie_persists_across_requests(gate_client):
    first = gate_client.get("/login?lang=id")
    assert "lang=id" in "\n".join(first.headers.getlist("Set-Cookie"))

    second = gate_client.get("/login")
    assert second.status_code == 200
    assert "Masuk untuk memulai tantangan." in second.get_data(as_text=True)


def test_seed_is_present_and_hashed(gate):
    assert count_rows(gate, "users") == 1
    row = fetch_one(gate, "SELECT * FROM users WHERE username = ?", (gate.SEED_USER,))
    assert row["pw_hash"] != gate.SEED_PASS
    assert check_password_hash(row["pw_hash"], gate.SEED_PASS)


def test_wrong_password_does_not_authenticate(gate_client):
    response = gate_client.post(
        "/login", data={"username": "siswa", "password": "wrong-password"}
    )

    assert response.status_code == 200
    assert b"Wrong username or password" in response.data
    assert gate_client.get("/validate").status_code == 401
