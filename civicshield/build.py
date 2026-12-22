"""Vercel build step: compile the Vite frontend into frontend/dist.

The FastAPI app serves that directory as static files (see the mount at the
end of backend/app/main.py), so one Vercel project hosts the full stack:
API under /api/*, UI everywhere else.
"""

import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
FRONTEND = ROOT / "frontend"


def run(*args: str) -> None:
    print("+", " ".join(args), flush=True)
    subprocess.run(list(args), cwd=FRONTEND, check=True)


def main() -> None:
    if not (FRONTEND / "package.json").is_file():
        sys.exit("build.py: frontend/package.json not found, cannot build UI")
    npm = shutil.which("npm")
    if npm is None:
        sys.exit("build.py: node/npm is not available in the build environment")
    # Windows resolves npm to a .cmd shim, which needs cmd /c to launch.
    prefix = ("cmd", "/c", npm) if os.name == "nt" else (npm,)
    if not (FRONTEND / "node_modules").is_dir():
        run(*prefix, "ci")
    run(*prefix, "run", "build")
    if not (FRONTEND / "dist" / "index.html").is_file():
        sys.exit("build.py: frontend build finished but dist/index.html is missing")
    print("build.py: frontend build OK ->", FRONTEND / "dist", flush=True)


if __name__ == "__main__":
    main()
