"""Scoreboard route + database integration tests."""
from __future__ import annotations

from tests.support.data import count_rows, fetch_one
from tests.support.flags import flag_for, sha256_flag


def _submit(client, flag, user="alice", *, follow=True):
    return client.post(
        "/submit",
        data={"flag": flag},
        headers={"X-Lab-User": user},
        follow_redirects=follow,
    )


def test_valid_submission_writes_a_solve_row(scoreboard, scoreboard_client):
    flag = flag_for("NovaShop", "A01")
    flag_hash = sha256_flag(flag)

    response = _submit(scoreboard_client, flag)

    assert response.status_code == 200
    assert b"Correct" in response.data
    row = fetch_one(
        scoreboard,
        "SELECT * FROM solves WHERE username = ? AND flag_hash = ?",
        ("alice", flag_hash),
    )
    assert row is not None


def test_duplicate_submission_keeps_one_row(scoreboard, scoreboard_client):
    flag = flag_for("MeridianBank", "A04")

    _submit(scoreboard_client, flag)
    response = _submit(scoreboard_client, flag)

    assert b"already captured" in response.data
    assert count_rows(scoreboard, "solves") == 1


def test_invalid_submission_writes_nothing(scoreboard, scoreboard_client):
    response = _submit(scoreboard_client, "FLAG{integration_not_real}")

    assert b"Incorrect" in response.data
    assert count_rows(scoreboard, "solves") == 0


def test_index_reflects_the_users_score(scoreboard_client):
    flag = flag_for("Corptal", "A06")

    _submit(scoreboard_client, flag, user="alice")
    response = scoreboard_client.get("/", headers={"X-Lab-User": "alice"})
    text = response.get_data(as_text=True)

    assert response.status_code == 200
    assert "1" in text
    assert "NovaShop" in text


def test_leaderboard_contains_both_users(scoreboard, scoreboard_client):
    first = flag_for("NovaShop", "A09")
    second = flag_for("MeridianBank", "A09")

    _submit(scoreboard_client, first, user="alice")
    _submit(scoreboard_client, second, user="bob")

    rows = scoreboard.leaderboard()
    assert {row["username"] for row in rows} == {"alice", "bob"}
    assert all(row["solved"] == 1 for row in rows)


def test_submission_without_header_uses_anon(scoreboard, scoreboard_client):
    flag = flag_for("LuminaBMS", "S2")

    response = scoreboard_client.post(
        "/submit", data={"flag": flag}, follow_redirects=True
    )

    assert b"Correct" in response.data
    assert scoreboard.user_solved("anon") == {sha256_flag(flag)}


def test_submit_requires_post(scoreboard_client):
    assert scoreboard_client.get("/submit").status_code == 405


def test_language_cookie_is_set_on_submit(scoreboard_client):
    response = scoreboard_client.post(
        "/submit?lang=id",
        data={"flag": "FLAG{integration_not_real}"},
        follow_redirects=False,
    )

    assert "lang=id" in "\n".join(response.headers.getlist("Set-Cookie"))

    follow_up = scoreboard_client.get(response.headers["Location"])
    assert "tidak valid" in follow_up.get_data(as_text=True)


def test_learn_and_guide_routes_are_reachable(scoreboard_client):
    assert scoreboard_client.get("/learn").status_code == 200
    assert scoreboard_client.get("/learn/A01").status_code == 200
    assert scoreboard_client.get("/learn/A99").status_code == 404
    assert scoreboard_client.get("/guide/lab1").status_code == 200
    assert scoreboard_client.get("/guide/missing").status_code == 200
