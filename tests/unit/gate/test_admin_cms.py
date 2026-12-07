"""Gate instructor CMS: authentication, add/delete, and password storage."""
from __future__ import annotations

from werkzeug.security import check_password_hash

from tests.support.data import count_rows, fetch_one


def _admin_login(client, gate):
    return client.post("/admin", data={"password": gate.ADMIN_PASSWORD})


def _as_admin(client, gate):
    response = _admin_login(client, gate)
    assert response.status_code == 302
    with client.session_transaction() as sess:
        assert sess["is_admin"] is True


def test_admin_login_rejects_wrong_password(gate, gate_client):
    response = gate_client.post("/admin", data={"password": "wrong"})

    assert response.status_code == 200
    assert b"Wrong admin password" in response.data
    with gate_client.session_transaction() as sess:
        assert "is_admin" not in sess


def test_admin_login_succeeds(gate, gate_client):
    response = _admin_login(gate_client, gate)

    assert response.status_code == 302
    assert response.headers["Location"].endswith("/admin")
    with gate_client.session_transaction() as sess:
        assert sess["is_admin"] is True


def test_admin_page_lists_users(gate, gate_client):
    _as_admin(gate_client, gate)
    response = gate_client.get("/admin")

    assert response.status_code == 200
    assert gate.SEED_USER in response.get_data(as_text=True)


def test_add_user_creates_hashed_password(gate, gate_client):
    _as_admin(gate_client, gate)
    response = gate_client.post(
        "/admin/add", data={"username": "student1", "password": "StudentPass1"}
    )

    assert response.status_code == 302
    assert "msg=added" in response.headers["Location"]
    row = fetch_one(gate, "SELECT * FROM users WHERE username = ?", ("student1",))
    assert row is not None
    assert row["pw_hash"] != "StudentPass1"
    assert check_password_hash(row["pw_hash"], "StudentPass1")


def test_new_user_can_log_in(gate, gate_client):
    _as_admin(gate_client, gate)
    gate_client.post("/admin/add", data={"username": "student1", "password": "StudentPass1"})

    student = gate.app.test_client()
    response = student.post(
        "/login", data={"username": "student1", "password": "StudentPass1"}
    )

    assert response.status_code == 302
    with student.session_transaction() as sess:
        assert sess["user"] == "student1"


def test_duplicate_user_is_rejected(gate, gate_client):
    _as_admin(gate_client, gate)
    gate_client.post("/admin/add", data={"username": "student1", "password": "pass"})
    before = count_rows(gate, "users")

    response = gate_client.post(
        "/admin/add", data={"username": "student1", "password": "other"}
    )

    assert response.status_code == 302
    assert "msg=exists" in response.headers["Location"]
    assert count_rows(gate, "users") == before


def test_empty_user_fields_are_rejected(gate, gate_client):
    _as_admin(gate_client, gate)
    before = count_rows(gate, "users")

    response = gate_client.post("/admin/add", data={"username": "", "password": ""})

    assert response.status_code == 302
    assert "msg=empty" in response.headers["Location"]
    assert count_rows(gate, "users") == before


def test_delete_user_removes_login(gate, gate_client):
    _as_admin(gate_client, gate)
    gate_client.post("/admin/add", data={"username": "student1", "password": "pass"})
    assert count_rows(gate, "users") == 2

    response = gate_client.post("/admin/delete", data={"username": "student1"})

    assert response.status_code == 302
    assert "msg=deleted" in response.headers["Location"]
    assert count_rows(gate, "users") == 1

    student = gate.app.test_client()
    login = student.post("/login", data={"username": "student1", "password": "pass"})
    assert login.status_code == 200
    assert b"Wrong username or password" in login.data


def test_non_admin_cannot_add_or_delete(gate, gate_client):
    before = count_rows(gate, "users")

    add = gate_client.post("/admin/add", data={"username": "x", "password": "y"})
    delete = gate_client.post("/admin/delete", data={"username": gate.SEED_USER})

    assert add.status_code == 302
    assert add.headers["Location"].endswith("/admin")
    assert delete.status_code == 302
    assert delete.headers["Location"].endswith("/admin")
    assert count_rows(gate, "users") == before


def test_admin_logout_clears_flag(gate, gate_client):
    _as_admin(gate_client, gate)
    response = gate_client.get("/admin/logout")

    assert response.status_code == 302
    with gate_client.session_transaction() as sess:
        assert "is_admin" not in sess


def test_admin_requires_password_but_returns_200_form(gate_client):
    response = gate_client.get("/admin")

    assert response.status_code == 200
    assert b"Instructor login" in response.data
