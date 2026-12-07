"""Load one Flask app in isolation, with a fresh SQLite database.

The labs all use module names `app` and `init_db`, and `init_db.py` reads
`LAB_DATA_DIR` at import time.  Loading them with a normal `import app` in one
pytest process would collide (lab2 would reuse lab1's module).  This helper:

* sets the per-app data-directory env vars *before* import,
* loads `init_db` under a unique module name but temporarily exposes it as
  `sys.modules["init_db"]` so `from init_db import ...` works,
* loads `app.py` under a unique module name (registered before exec so Flask's
  `get_root_path()` can find templates/static),
* seeds the database and secret files, then restores `sys.modules`.

Lab4 is special: its door-PIN file path is derived from `app.py`'s location, so
the loader redirects it into the test's temp directory before writing.
"""
from __future__ import annotations

import importlib.util
import sys
import uuid
from contextlib import contextmanager
from pathlib import Path
from types import ModuleType
from typing import Iterator

ROOT = Path(__file__).resolve().parents[2]

LABS: dict[str, Path] = {
    "gate": ROOT / "gate",
    "scoreboard": ROOT / "scoreboard",
    "lab1": ROOT / "lab1-shop",
    "lab2": ROOT / "lab2-bank",
    "lab3": ROOT / "lab3-intranet",
    "lab4": ROOT / "lab4-tower",
}

RESET_KEYS = {
    "lab1": "reset-novashop",
    "lab2": "reset-meridian",
    "lab3": "reset-corptal",
    "lab4": "reset-lumina",
}


def _load_module(name: str, path: Path) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise ImportError(f"Cannot load {path}")
    module = importlib.util.module_from_spec(spec)
    # Register before exec: Flask's get_root_path() looks the module up here.
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


@contextmanager
def load_lab(lab: str, tmp_path: Path, monkeypatch) -> Iterator[ModuleType]:
    """Yield the loaded app module for `lab` with an isolated data directory."""
    if lab not in LABS:
        raise KeyError(f"Unknown lab {lab!r}; choose from {sorted(LABS)}")
    lab_dir = LABS[lab]
    data_dir = Path(tmp_path) / f"{lab}-data"
    data_dir.mkdir(parents=True, exist_ok=True)

    monkeypatch.setenv("LAB_DATA_DIR", str(data_dir))
    monkeypatch.setenv("SCORE_DATA_DIR", str(data_dir))
    monkeypatch.setenv("GATE_DATA_DIR", str(data_dir))
    monkeypatch.setenv("SCOREBOARD_SECRET", "test-scoreboard-secret")
    monkeypatch.setenv("GATE_SECRET", "test-gate-secret")
    if lab in RESET_KEYS:
        monkeypatch.setenv("LAB_RESET_KEY", RESET_KEYS[lab])

    suffix = uuid.uuid4().hex
    init_name = f"_owasp_{lab}_{suffix}_init_db"
    app_name = f"_owasp_{lab}_{suffix}_app"
    old_init = sys.modules.get("init_db")
    loaded: list[str] = []

    try:
        init_mod: ModuleType | None = None
        init_path = lab_dir / "init_db.py"
        if init_path.exists():
            init_mod = _load_module(init_name, init_path)
            loaded.append(init_name)
            # app.py does `from init_db import ...`; expose the correct module.
            sys.modules["init_db"] = init_mod

        app_mod = _load_module(app_name, lab_dir / "app.py")
        loaded.append(app_name)

        if lab == "gate":
            app_mod.init_db()
        elif lab == "scoreboard":
            # init_scores() already ran at module import.
            pass
        else:
            app_mod.init()
            if lab == "lab1":
                app_mod._write_secret_file()
            elif lab == "lab2":
                app_mod._write_secrets()
            elif lab == "lab3":
                app_mod._write_secret()
            elif lab == "lab4":
                # app.py derives DOORPIN_FILE from its own source location.
                app_mod.DOORPIN_FILE = str(data_dir / "secret_doorpin.txt")
                app_mod._write_secret()

        yield app_mod
    finally:
        for name in reversed(loaded):
            sys.modules.pop(name, None)
        if old_init is not None:
            sys.modules["init_db"] = old_init
        else:
            sys.modules.pop("init_db", None)
