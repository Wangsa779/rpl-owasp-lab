"""Runtime flag manifest and plaintext flag discovery.

`scoreboard/flags.json` deliberately contains only SHA-256 hashes (plus lab/code
metadata) — it must never leak plaintext flags.  Tests therefore:

1. Load that manifest dynamically from disk.
2. Discover candidate plaintext flags from the lab source/docs at runtime.
3. Keep only candidates whose SHA-256 is present in the manifest.

No plaintext flag strings are hardcoded here.  Adding a flag to a lab and to
`flags.json` automatically makes it available to the tests.
"""
from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
MANIFEST_PATH = ROOT / "scoreboard" / "flags.json"

with MANIFEST_PATH.open(encoding="utf-8") as _f:
    MANIFEST: dict[str, dict[str, str]] = json.load(_f)

FLAG_HASHES = MANIFEST  # hash -> {"lab", "code", "name"}

_FLAG_RE = re.compile(r"FLAG\{[^}\r\n]+\}")
_EXCLUDED_PARTS = {
    ".git",
    ".venv",
    "venv",
    "__pycache__",
    "node_modules",
    ".pytest_cache",
    "htmlcov",
    "test-results",
    "playwright-report",
    "tests",
}
_SCANNED_SUFFIXES = {".py", ".html", ".md", ".txt", ".json", ".js"}
_MAX_FILE_BYTES = 2 * 1024 * 1024


def sha256_flag(flag: str) -> str:
    """Return the manifest key for a plaintext flag."""
    return hashlib.sha256(flag.encode("utf-8")).hexdigest()


def _discover_candidates() -> set[str]:
    candidates: set[str] = set()
    for path in ROOT.rglob("*"):
        if not path.is_file():
            continue
        if any(part in _EXCLUDED_PARTS for part in path.parts):
            continue
        if path.suffix.lower() not in _SCANNED_SUFFIXES:
            continue
        try:
            if path.stat().st_size > _MAX_FILE_BYTES:
                continue
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        candidates.update(_FLAG_RE.findall(text))
    return candidates


DISCOVERED_FLAGS = frozenset(_discover_candidates())
VALID_FLAGS = frozenset(f for f in DISCOVERED_FLAGS if sha256_flag(f) in MANIFEST)
PLAINTEXT_BY_HASH: dict[str, str] = {sha256_flag(f): f for f in VALID_FLAGS}

FLAGS_BY_LAB: dict[str, dict[str, str]] = {}
for _hash, _meta in MANIFEST.items():
    _plain = PLAINTEXT_BY_HASH.get(_hash)
    if _plain is not None:
        FLAGS_BY_LAB.setdefault(_meta["lab"], {})[_meta["code"]] = _plain


def flags_for_lab(lab: str) -> dict[str, str]:
    """Return {code: plaintext} for a lab, e.g. flags_for_lab('NovaShop')."""
    return dict(FLAGS_BY_LAB.get(lab, {}))


def flag_for(lab: str, code: str) -> str:
    """Return the plaintext flag for a lab/code, discovered from source."""
    try:
        return FLAGS_BY_LAB[lab][code]
    except KeyError as exc:
        raise KeyError(f"No discovered plaintext flag for {lab}/{code}") from exc


def manifest_for(lab: str, code: str) -> dict[str, str] | None:
    """Return the manifest entry (including hash) for a lab/code."""
    for h, meta in MANIFEST.items():
        if meta["lab"] == lab and meta["code"] == code:
            return {"hash": h, **meta}
    return None


def missing_manifest_plaintexts() -> set[str]:
    """Manifest hashes for which no plaintext flag could be discovered."""
    return set(MANIFEST) - set(PLAINTEXT_BY_HASH)
