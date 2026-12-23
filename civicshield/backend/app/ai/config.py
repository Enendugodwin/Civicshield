"""Environment-based configuration for the AI provider.

Never read API keys in frontend code. All values come from backend env vars.

Primary provider: DeepSeek (OpenAI-compatible chat-completions API)
  CIVICSHIELD_AI_PROVIDER: "deepseek" | "muse_spark" | "mock" | "disabled"
                           (default: mock)
  DEEPSEEK_API_KEY: bearer token for DeepSeek / OpenCode Go gateway
  DEEPSEEK_API_BASE_URL: override base URL (default https://api.deepseek.com/v1)
  DEEPSEEK_MODEL_ID: model identifier (default "deepseek-chat";
                     OpenCode Go gateway example: "deepseek-v4.1-flash")
  OPENCODE_GO_API_KEY / OPENCODE_GO_BASE_URL / OPENCODE_GO_MODEL_ID: optional
    aliases used when the DeepSeek variables are unset (OpenCode Go serves
    DeepSeek models from https://opencode.ai/inference/go/v1).

Legacy Meta Muse Spark vars are still read when provider == "muse_spark":
  META_API_KEY, META_API_BASE_URL (default https://api.meta.com/v1),
  META_MODEL_ID (default "muse-spark").

Common: AI_TIMEOUT_SECONDS (default 15.0), AI_MAX_RETRIES (default 1).
"""
from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


DEEPSEEK_DEFAULT_BASE_URL = "https://api.deepseek.com/v1"
DEEPSEEK_DEFAULT_MODEL_ID = "deepseek-chat"
DEFAULT_BASE_URL = "https://api.meta.com/v1"  # legacy Meta Muse Spark
DEFAULT_MODEL_ID = "muse-spark"


@dataclass(frozen=True)
class AIConfig:
    provider: str = "mock"
    api_key: str | None = None
    base_url: str = DEEPSEEK_DEFAULT_BASE_URL
    model_id: str = DEEPSEEK_DEFAULT_MODEL_ID
    timeout_seconds: float = 15.0
    max_retries: int = 1

    @property
    def model_enabled(self) -> bool:
        return self.provider in ("deepseek", "muse_spark") and bool(self.api_key)


#: Path of the .env file most recently loaded by _load_dotenv (None if none).
#: Reported via ai_service.status() so a mock/offline status is diagnosable
#: without ever exposing the key itself.
LAST_DOTENV_FILE: str | None = None


def _load_dotenv() -> str | None:
    """Load KEY=VALUE lines from a nearby .env into os.environ (no override).

    Searches: $CIVICSHIELD_DOTENV, cwd/.env, this file's backend/ and repo
    parents' .env. Stdlib only; missing files are a no-op. Returns the first
    file that contributed at least one value, else None.
    """
    global LAST_DOTENV_FILE
    candidates: list[Path] = []
    explicit = os.environ.get("CIVICSHIELD_DOTENV")
    if explicit:
        candidates.append(Path(explicit))
    here = Path(__file__).resolve()
    candidates.append(Path.cwd() / ".env")
    for parent in [here, *here.parents]:
        candidates.append(parent / ".env")
        if parent.name == "civicshield":
            break
    seen: set[str] = set()
    loaded_from: str | None = None
    for path in candidates:
        key = str(path)
        if key in seen:
            continue
        seen.add(key)
        try:
            text = path.read_text(encoding="utf-8-sig")
        except OSError:
            continue
        for raw_line in text.splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            if line.lower().startswith("export "):
                line = line[7:].strip()
            name, _, value = line.partition("=")
            name = name.strip()
            if not name or name in os.environ or not name.isidentifier():
                continue
            value = value.strip().strip('"').strip("'")
            if value == "":
                continue  # empty placeholder: behave as unset so a later
                # filled-in value is picked up without a restart
            os.environ[name] = value
            if loaded_from is None:
                loaded_from = str(path)
    if loaded_from is not None:
        LAST_DOTENV_FILE = loaded_from
    return loaded_from


def _first(src: dict, *names: str, default: str | None = None) -> str | None:
    for name in names:
        value = src.get(name)
        if value:
            return str(value)
    return default


def load_ai_config(env: dict | None = None) -> AIConfig:
    if env is None:
        _load_dotenv()
    src = env if env is not None else os.environ
    provider = str(src.get("CIVICSHIELD_AI_PROVIDER", "mock")).strip().lower().replace("-", "_")
    aliases = {"opencode_go": "deepseek", "opencode_go_gateway": "deepseek",
               "meta": "muse_spark", "metamuse": "muse_spark", "muse": "muse_spark"}
    provider = aliases.get(provider, provider)
    if provider not in ("deepseek", "muse_spark", "mock", "disabled"):
        provider = "mock"
    try:
        timeout = float(src.get("AI_TIMEOUT_SECONDS", 15.0))
    except (TypeError, ValueError):
        timeout = 15.0
    timeout = min(max(timeout, 1.0), 120.0)
    try:
        retries = int(src.get("AI_MAX_RETRIES", 1))
    except (TypeError, ValueError):
        retries = 1
    retries = min(max(retries, 0), 3)

    if provider == "muse_spark":
        api_key = _first(src, "META_API_KEY")
        base_url = _first(src, "META_API_BASE_URL", default=DEFAULT_BASE_URL)
        model_id = _first(src, "META_MODEL_ID", default=DEFAULT_MODEL_ID)
    else:
        api_key = _first(src, "DEEPSEEK_API_KEY", "OPENCODE_GO_API_KEY")
        base_url = _first(src, "DEEPSEEK_API_BASE_URL", "OPENCODE_GO_BASE_URL",
                          "OPENCODE_GO_API_BASE_URL", default=DEEPSEEK_DEFAULT_BASE_URL)
        model_id = _first(src, "DEEPSEEK_MODEL_ID", "OPENCODE_GO_MODEL_ID",
                          default=DEEPSEEK_DEFAULT_MODEL_ID)
    return AIConfig(
        provider=provider,
        api_key=api_key or None,
        base_url=str(base_url or DEEPSEEK_DEFAULT_BASE_URL).rstrip("/"),
        model_id=str(model_id or DEEPSEEK_DEFAULT_MODEL_ID),
        timeout_seconds=timeout,
        max_retries=retries,
    )
