"""Test determinism and isolation.

- Background protector threads stay off under pytest. Event hooks still
  enqueue (notify_event), and tests drain the queue explicitly via
  process_queue_sync or call run_protection synchronously. Threading is
  exercised on the live server, not the suite.
- Force the offline mock AI provider so tests never read a developer's local
  backend/.env, call the live model, or block on network timeouts (the live
  path is covered with injected http_post fakes in test_ai_mock.py).
- Unit tests run against an explicit SQLite URL; the application itself
  defaults to PostgreSQL (DATABASE_URL=postgresql+psycopg://...).
"""
import os

os.environ.setdefault("CIVICSHIELD_NO_THREADS", "1")
os.environ["CIVICSHIELD_AI_PROVIDER"] = "mock"
os.environ.pop("META_API_KEY", None)
os.environ.pop("DEEPSEEK_API_KEY", None)
os.environ.pop("OPENCODE_GO_API_KEY", None)
os.environ["DATABASE_URL"] = os.environ.get(
    "CIVICSHIELD_TEST_DATABASE_URL", "sqlite:///./civicshield-test.db")
os.environ.setdefault("CIVICSHIELD_AUTH_MODE", "demo")
