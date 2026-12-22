"""Local state store for the AVDS agent with restrictive file permissions."""
from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path
from typing import Any


class LocalStore:
    def __init__(self, root: str | Path):
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)
        self._restrict_dir()

    def _restrict_dir(self) -> None:
        if os.name != "nt":
            try:
                os.chmod(self.root, 0o700)
            except OSError:
                pass

    def path(self, name: str) -> Path:
        return self.root / name

    def read_json(self, name: str, default: Any = None) -> Any:
        p = self.path(name)
        try:
            return json.loads(p.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return default

    def write_json(self, name: str, value: Any) -> Path:
        p = self.path(name)
        p.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=str(p.parent), prefix=".tmp-", suffix=".json")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(value, fh, indent=2, sort_keys=True)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, p)
            self._restrict_file(p)
        finally:
            try:
                if os.path.exists(tmp):
                    os.unlink(tmp)
            except OSError:
                pass
        return p

    def write_bytes(self, name: str, data: bytes) -> Path:
        p = self.path(name)
        p.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=str(p.parent), prefix=".tmp-")
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(data)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, p)
            self._restrict_file(p)
        finally:
            try:
                if os.path.exists(tmp):
                    os.unlink(tmp)
            except OSError:
                pass
        return p

    def read_bytes(self, name: str) -> bytes | None:
        try:
            return self.path(name).read_bytes()
        except OSError:
            return None

    def exists(self, name: str) -> bool:
        return self.path(name).is_file()

    def remove(self, name: str) -> None:
        p = self.path(name)
        try:
            if p.is_dir():
                import shutil
                shutil.rmtree(p)
            elif p.exists():
                p.unlink()
        except OSError:
            pass

    @staticmethod
    def _restrict_file(p: Path) -> None:
        if os.name != "nt":
            try:
                os.chmod(p, 0o600)
            except OSError:
                pass
