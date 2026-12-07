"""Scoreboard board construction, solve storage, and leaderboard ordering."""
from __future__ import annotations

from tests.support.flags import MANIFEST, flag_for, sha256_flag


def test_board_has_all_37_cells(scoreboard):
    board = scoreboard.build_board(set())

    assert [row["lab"] for row in board] == [
        "NovaShop",
        "MeridianBank",
        "Corptal",
        "LuminaBMS",
    ]
    assert [row["total"] for row in board] == [10, 10, 10, 7]
    assert sum(row["total"] for row in board) == 37
    assert all(not cell["done"] for row in board for cell in row["rows"])
    assert next(row for row in board if row["lab"] == "LuminaBMS")["story"] is True


def test_board_marks_only_the_solved_cell(scoreboard):
    flag = flag_for("NovaShop", "A01")
    board = scoreboard.build_board({sha256_flag(flag)})
    shop = next(row for row in board if row["lab"] == "NovaShop")

    assert shop["solved"] == 1
    assert next(cell for cell in shop["rows"] if cell["code"] == "A01")["done"] is True
    assert sum(1 for cell in shop["rows"] if cell["done"]) == 1


def test_cell_table_covers_every_manifest_entry(scoreboard):
    assert len(scoreboard.CELL) == len(MANIFEST) == 37
    for flag_hash, meta in MANIFEST.items():
        cell = scoreboard.CELL[(meta["lab"], meta["code"])]
        assert cell["hash"] == flag_hash
        assert cell["name"] == meta["name"]


def test_record_solve_is_idempotent(scoreboard):
    flag = flag_for("MeridianBank", "A02")
    flag_hash = sha256_flag(flag)

    scoreboard.record_solve("alice", flag_hash)
    scoreboard.record_solve("alice", flag_hash)

    assert scoreboard.user_solved("alice") == {flag_hash}


def test_user_solved_is_per_user(scoreboard):
    first = sha256_flag(flag_for("NovaShop", "A02"))
    second = sha256_flag(flag_for("Corptal", "A02"))

    scoreboard.record_solve("alice", first)
    scoreboard.record_solve("bob", second)

    assert scoreboard.user_solved("alice") == {first}
    assert scoreboard.user_solved("bob") == {second}


def test_leaderboard_orders_by_count_then_earliest_last_solve(scoreboard):
    hashes = list(MANIFEST)
    conn = scoreboard.sdb()
    conn.executemany(
        "INSERT INTO solves (username, flag_hash, ts) VALUES (?,?,?)",
        [
            ("alice", hashes[0], "2026-01-01 00:00:00"),
            ("alice", hashes[1], "2026-01-02 00:00:00"),
            ("bob", hashes[2], "2026-01-03 00:00:00"),
            ("carol", hashes[3], "2026-01-01 12:00:00"),
        ],
    )
    conn.commit()
    conn.close()

    rows = scoreboard.leaderboard()

    assert [(row["username"], row["solved"]) for row in rows] == [
        ("alice", 2),
        ("carol", 1),
        ("bob", 1),
    ]


def test_leaderboard_excludes_users_without_solves(scoreboard):
    assert scoreboard.leaderboard() == []


def test_init_scores_is_idempotent(scoreboard):
    scoreboard.init_scores()
    scoreboard.record_solve("alice", next(iter(MANIFEST)))
    scoreboard.init_scores()

    assert scoreboard.user_solved("alice") == {next(iter(MANIFEST))}


def test_current_user_reads_the_nginx_header(scoreboard):
    with scoreboard.app.test_request_context("/", headers={"X-Lab-User": "siswa"}):
        assert scoreboard.current_user() == "siswa"


def test_current_user_defaults_to_anon(scoreboard):
    with scoreboard.app.test_request_context("/"):
        assert scoreboard.current_user() == "anon"
