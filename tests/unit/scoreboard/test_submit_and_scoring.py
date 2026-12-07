"""Scoreboard flag submission, idempotency, and per-user isolation."""
from __future__ import annotations

from tests.support.data import count_rows
from tests.support.flags import flag_for, sha256_flag


def _submit(client, flag, user="alice", *, follow=True):
    return client.post(
        "/submit",
        data={"flag": flag},
        headers={"X-Lab-User": user},
        follow_redirects=follow,
    )


def test_known_flag_is_accepted_and_recorded(scoreboard, scoreboard_client):
    flag = flag_for("NovaShop", "A01")

    response = _submit(scoreboard_client, flag)

    assert response.status_code == 200
    assert b"Correct" in response.data
    assert scoreboard.user_solved("alice") == {sha256_flag(flag)}
    assert count_rows(scoreboard, "solves") == 1


def test_duplicate_flag_is_idempotent(scoreboard, scoreboard_client):
    flag = flag_for("MeridianBank", "A01")

    first = _submit(scoreboard_client, flag)
    second = _submit(scoreboard_client, flag)

    assert b"Correct" in first.data
    assert b"already captured" in second.data
    assert count_rows(scoreboard, "solves") == 1


def test_unknown_flag_is_rejected(scoreboard, scoreboard_client):
    response = _submit(scoreboard_client, "FLAG{this_is_not_a_real_flag}")

    assert response.status_code == 200
    assert b"Incorrect" in response.data
    assert count_rows(scoreboard, "solves") == 0


def test_flag_is_trimmed_before_hashing(scoreboard, scoreboard_client):
    flag = flag_for("Corptal", "A03")

    response = _submit(scoreboard_client, f"  {flag}\n")

    assert b"Correct" in response.data
    assert scoreboard.user_solved("alice") == {sha256_flag(flag)}


def test_flag_matching_is_case_sensitive(scoreboard, scoreboard_client):
    flag = flag_for("NovaShop", "A05")

    response = _submit(scoreboard_client, flag.lower())

    assert b"Incorrect" in response.data
    assert count_rows(scoreboard, "solves") == 0


def test_empty_flag_is_rejected(scoreboard_client):
    response = _submit(scoreboard_client, "")

    assert b"Incorrect" in response.data


def test_oversized_flag_is_rejected_without_crashing(scoreboard_client):
    response = _submit(scoreboard_client, "FLAG{" + ("a" * 10_000) + "}")

    assert response.status_code == 200
    assert b"Incorrect" in response.data


def test_same_flag_is_isolated_per_user(scoreboard, scoreboard_client):
    flag = flag_for("LuminaBMS", "S1")

    _submit(scoreboard_client, flag, user="alice")
    _submit(scoreboard_client, flag, user="bob")

    assert scoreboard.user_solved("alice") == {sha256_flag(flag)}
    assert scoreboard.user_solved("bob") == {sha256_flag(flag)}
    assert count_rows(scoreboard, "solves") == 2


def test_missing_identity_header_scores_anon(scoreboard, scoreboard_client):
    flag = flag_for("NovaShop", "A10")

    response = scoreboard_client.post(
        "/submit", data={"flag": flag}, follow_redirects=True
    )

    assert b"Correct" in response.data
    assert scoreboard.user_solved("anon") == {sha256_flag(flag)}


def test_header_identity_is_treated_as_data(scoreboard, scoreboard_client):
    flag = flag_for("MeridianBank", "A10")
    hostile = "alice' OR 1=1--"

    response = _submit(scoreboard_client, flag, user=hostile)

    assert b"Correct" in response.data
    assert scoreboard.user_solved(hostile) == {sha256_flag(flag)}
    assert scoreboard.user_solved("alice") == set()


def test_known_flag_message_names_the_lab_and_code(scoreboard_client):
    flag = flag_for("NovaShop", "A03")

    response = _submit(scoreboard_client, flag)
    text = response.get_data(as_text=True)

    assert "NovaShop" in text
    assert "A03" in text
    assert "Injection" in text


def test_submit_requires_post(scoreboard_client):
    assert scoreboard_client.get("/submit").status_code == 405


def test_language_cookie_applies_to_submit_messages(scoreboard_client):
    response = scoreboard_client.post(
        "/submit?lang=id",
        data={"flag": "FLAG{still_not_real}"},
        follow_redirects=False,
    )

    assert "lang=id" in "\n".join(response.headers.getlist("Set-Cookie"))

    follow_up = scoreboard_client.get(response.headers["Location"])
    assert "tidak valid" in follow_up.get_data(as_text=True)


def test_result_alert_is_popped_after_rendering(scoreboard_client):
    flag = flag_for("Corptal", "A08")
    scoreboard_client.post(
        "/submit", data={"flag": flag}, headers={"X-Lab-User": "alice"}
    )

    first = scoreboard_client.get("/", headers={"X-Lab-User": "alice"})
    second = scoreboard_client.get("/", headers={"X-Lab-User": "alice"})

    assert b"Correct" in first.data
    assert b"Correct" not in second.data
