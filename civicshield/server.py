"""Vercel entrypoint shim for the CivicShield FastAPI app.

The app itself lives in backend/app/main.py and uses `from app...` imports
plus sibling modules (baseline_guard, impact_engine, recovery) at the repo
level. This shim reproduces the local runtime layout (backend/ for `app.*`,
project root for the sibling modules) and re-exports `app` from a
root-level module, which is what Vercel's Python preset detects.
"""

import sys
from pathlib import Path

_HERE = Path(__file__).resolve().parent
for _p in (_HERE / "backend", _HERE):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from app.main import app  # noqa: E402,F401  (re-exported for Vercel)
