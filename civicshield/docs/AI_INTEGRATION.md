# AI Integration (DeepSeek)

Implementation: `backend/app/ai/config.py` + `backend/app/ai/muse_spark_adapter.py`
(OpenAI-compatible chat-completions adapter) + `backend/app/ai/ai_service.py`,
schemas in `backend/app/ai/schemas.py` (`schemas2.py` kept for backward compat),
fallback in `deterministic_fallback.py`.

Config via env (`civicshield/.env.example`, referenced by `docker-compose.yml`):

- `CIVICSHIELD_AI_PROVIDER`: `deepseek` | `mock` | `disabled` (default `mock`)
  - legacy `muse_spark` is still accepted for backward compatibility
- `DEEPSEEK_API_KEY` (required for live `deepseek`)
- `DEEPSEEK_API_BASE_URL` (default `https://api.deepseek.com/v1`)
- `DEEPSEEK_MODEL_ID` (default `deepseek-chat`; when using the OpenCode Go
  gateway use `https://opencode.ai/inference/go/v1` + `deepseek-v4.1-flash`)
- `OPENCODE_GO_API_KEY` / `OPENCODE_GO_BASE_URL` / `OPENCODE_GO_MODEL_ID` are
  accepted as aliases when the `DEEPSEEK_*` variables are unset
- `AI_TIMEOUT_SECONDS`, `AI_MAX_RETRIES`

To connect DeepSeek: put `CIVICSHIELD_AI_PROVIDER=deepseek` plus
`DEEPSEEK_API_KEY` (and optionally `DEEPSEEK_API_BASE_URL` / `DEEPSEEK_MODEL_ID`)
in `civicshield/.env` or `civicshield/backend/.env` (either file is auto-loaded
at request time, stdlib-only, no package needed; real env vars take precedence;
`export KEY=...` and BOM-prefixed files are accepted), restart the backend, then
check `GET /api/remediation/ai/status` (`mode: live` means connected, otherwise
`offline-fallback`). The status also reports `has_key` (key present, never its
value) and `dotenv_file` (which `.env` supplied values, or null) so a
mock/offline result is self-diagnosing. If `provider` is still `mock`, the
`CIVICSHIELD_AI_PROVIDER=deepseek` line never reached the server process. The
OpenCode Go gateway requires a session header (`x-opencode-session`, sent
automatically) and a browser-like `User-Agent` (also sent automatically).

Endpoints using it: `POST /api/remediation/propose`,
`POST /api/findings/{fid}/explain`, `POST /api/findings/{fid}/remediation-plan`,
`POST /api/incidents/{iid}/summary`, plus the AI assistant chat / agent team
synthesis. Every response carries `model_used` (`<model-id>` live, `fallback`
offline). Minimal context only (finding+evidence+criticality+deps);
JSON-schema-validated output; deterministic template fallback when unavailable
or invalid; disable via `disabled`.

Privacy: no bulk DB export to model. Tests: `backend/tests/test_ai_mock.py`
(mock provider incl. failure/malformed cases). Verify model id/endpoints against
current DeepSeek/gateway docs before use.
