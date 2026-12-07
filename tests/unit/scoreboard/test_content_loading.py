"""Scoreboard material/guide loading and content routes."""
from __future__ import annotations

import pytest


def test_material_loads_english_and_indonesian(scoreboard):
    english = scoreboard.load_material("en")
    indonesian = scoreboard.load_material("id")

    assert set(english) >= {f"A{n:02d}" for n in range(1, 11)}
    assert set(indonesian) >= {f"A{n:02d}" for n in range(1, 11)}


def test_unknown_language_falls_back_to_english(scoreboard):
    assert scoreboard.load_material("fr") == scoreboard.load_material("en")


def test_missing_material_directory_returns_empty(scoreboard, tmp_path, monkeypatch):
    monkeypatch.setattr(scoreboard, "MATERIAL_DIR", str(tmp_path / "missing"))

    assert scoreboard.load_material("en") == {}


def test_guides_load_for_all_labs(scoreboard):
    for key in ("lab1", "lab2", "lab3", "lab4"):
        assert scoreboard.load_guide(key, "en") is not None
        assert scoreboard.load_guide(key, "id") is not None


def test_unknown_guide_returns_none(scoreboard):
    assert scoreboard.load_guide("does-not-exist", "en") is None


@pytest.mark.xfail(
    strict=False,
    reason="known path traversal: guide key is joined into a filesystem path",
)
def test_guide_key_cannot_escape_guide_directory(scoreboard):
    assert scoreboard.load_guide("../flags", "en") is None


def test_learn_index_and_articles_render(scoreboard_client):
    assert scoreboard_client.get("/learn").status_code == 200

    article = scoreboard_client.get("/learn/a01")
    assert article.status_code == 200
    assert b"A01" in article.data

    upper = scoreboard_client.get("/learn/A10")
    assert upper.status_code == 200
    assert b"A10" in upper.data


def test_unknown_learn_code_is_404(scoreboard_client):
    assert scoreboard_client.get("/learn/A99").status_code == 404


def test_known_guide_renders(scoreboard_client):
    response = scoreboard_client.get("/guide/lab1")

    assert response.status_code == 200
    assert b"NovaShop" in response.data or b"lab1" in response.data


def test_unknown_guide_renders_placeholder(scoreboard_client):
    response = scoreboard_client.get("/guide/not-a-lab")

    assert response.status_code == 200


def test_language_toggle_sets_cookie(scoreboard_client):
    response = scoreboard_client.get("/learn?lang=id")
    cookies = "\n".join(response.headers.getlist("Set-Cookie"))

    assert response.status_code == 200
    assert "lang=id" in cookies


def test_index_renders_all_labs_and_total(scoreboard_client):
    response = scoreboard_client.get("/", headers={"X-Lab-User": "alice"})
    text = response.get_data(as_text=True)

    assert response.status_code == 200
    for lab in ("NovaShop", "MeridianBank", "Corptal", "LuminaBMS"):
        assert lab in text
    assert "37" in text
    assert "alice" in text
