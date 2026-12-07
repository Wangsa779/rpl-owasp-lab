"""Flag manifest integrity: hashes, metadata, and runtime plaintext discovery."""
from __future__ import annotations

from collections import Counter

from tests.support import flags as F


def test_manifest_has_37_unique_hashes():
    assert len(F.MANIFEST) == 37
    assert len(set(F.MANIFEST)) == 37


def test_manifest_contains_no_plaintext_flags():
    assert "FLAG{" not in F.MANIFEST_PATH.read_text(encoding="utf-8")


def test_manifest_has_expected_lab_distribution():
    counts = Counter(meta["lab"] for meta in F.MANIFEST.values())

    assert counts == {
        "NovaShop": 10,
        "MeridianBank": 10,
        "Corptal": 10,
        "LuminaBMS": 7,
    }


def test_manifest_codes_are_complete():
    by_lab: dict[str, set[str]] = {}
    for meta in F.MANIFEST.values():
        by_lab.setdefault(meta["lab"], set()).add(meta["code"])

    for lab in ("NovaShop", "MeridianBank", "Corptal"):
        assert by_lab[lab] == {f"A{n:02d}" for n in range(1, 11)}
    assert by_lab["LuminaBMS"] == {f"S{n}" for n in range(1, 8)}


def test_manifest_metadata_is_unique_and_named():
    pairs = [(meta["lab"], meta["code"]) for meta in F.MANIFEST.values()]
    assert len(pairs) == len(set(pairs))
    assert all(meta["name"].strip() for meta in F.MANIFEST.values())


def test_every_manifest_hash_has_a_discovered_plaintext():
    assert F.missing_manifest_plaintexts() == set()
    assert len(F.VALID_FLAGS) == 37


def test_discovered_plaintexts_hash_exactly_to_the_manifest():
    discovered_hashes = {F.sha256_flag(flag) for flag in F.VALID_FLAGS}
    assert discovered_hashes == set(F.MANIFEST)


def test_plaintext_lookup_matches_manifest_metadata():
    for lab, codes in F.FLAGS_BY_LAB.items():
        for code, flag in codes.items():
            meta = F.manifest_for(lab, code)
            assert meta is not None
            assert meta["hash"] == F.sha256_flag(flag)
            assert meta["lab"] == lab
            assert meta["code"] == code


def test_flag_for_returns_a_valid_plaintext():
    flag = F.flag_for("NovaShop", "A01")

    assert flag.startswith("FLAG{") and flag.endswith("}")
    assert F.sha256_flag(flag) in F.MANIFEST
    assert F.MANIFEST[F.sha256_flag(flag)]["code"] == "A01"


def test_flag_for_unknown_code_raises():
    import pytest

    with pytest.raises(KeyError):
        F.flag_for("NovaShop", "Z99")


def test_scoreboard_cell_table_matches_the_manifest(scoreboard):
    assert len(scoreboard.CELL) == len(F.MANIFEST) == 37
    for flag_hash, meta in F.MANIFEST.items():
        cell = scoreboard.CELL[(meta["lab"], meta["code"])]
        assert cell["hash"] == flag_hash
        assert cell["name"] == meta["name"]
