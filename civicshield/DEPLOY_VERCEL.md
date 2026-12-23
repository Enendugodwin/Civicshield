# Deploying CivicShield to Vercel (full stack, one project)

One Vercel project hosts everything: the FastAPI backend serves `/api/*`
and the built Vite frontend serves every other path (with SPA fallback to
`index.html`).

## How it works

- `pyproject.toml` — Vercel Python preset: dependencies, `entrypoint =
  "server:app"`, and `build = "python build.py"`.
- `server.py` — root-level entrypoint shim that re-exports `app` from
  `backend/app/main.py` (Vercel only auto-detects root-level modules).
- `build.py` — build step: `npm ci && npm run build` in `frontend/`,
  producing `frontend/dist`, which the API serves via `StaticFiles`.
- `backend/app/database.py` — on Vercel (`VERCEL=1`, set automatically)
  the SQLite file defaults to `/tmp/civicshield.db`, the only writable
  path on serverless functions. Set `DATABASE_URL` to override.
- Startup auto-seed — when the DB has zero assets, the demo estate is
  seeded (`CIVICSHIELD_AUTO_SEED=1`, default on; `CIVICSHIELD_SEED_ENV`
  picks estate `a`/`b`/`c`). Existing data is never wiped.

## Deploy (Git import, recommended)

1. Commit and push this branch:
   `git add civicshield && git commit -m "Prepare Vercel full-stack deploy"
   && git push`
2. In the Vercel dashboard: Add New Project -> import
   `Enendugodwin/Civicshield` -> set **Root Directory** to `civicshield`.
3. Framework Preset resolves from `pyproject.toml`; Python 3.12 from
   `.python-version`. No build/output overrides needed.
4. Environment variables (optional, all have working defaults):
   - `DATABASE_URL` — PostgreSQL connection string for the application
     database. `psycopg[binary]` is bundled in the dependencies. For example a
     managed Postgres such as Vercel Postgres / Neon:
     Format: `postgresql+psycopg://user:pass@host/db`.
   - `CIVICSHIELD_SEED_ENV` — `a` (water utility, default), `b`, or `c`.
   - `CIVICSHIELD_CORS_ORIGINS` — only needed if the UI is ever hosted
     on another domain; same-project needs no CORS.
   - AI: `CIVICSHIELD_AI_PROVIDER=deepseek`, `DEEPSEEK_API_KEY`,
     `DEEPSEEK_API_BASE_URL`, `DEEPSEEK_MODEL_ID` (defaults to offline mock
     fallback when no key is set; nothing required).
5. Deploy. First cold start seeds the DB, so it takes a little longer.

## Deploy (CLI)

```powershell
npm i -g vercel
cd civicshield
vercel        # preview
vercel --prod # production
```

## Know before you demo

- **Data resets.** `/tmp` SQLite is per-instance and ephemeral: cold
  starts, redeploys, and scaling wipe demo data (auto-seed restores the
  fixture estate, but your edits vanish). For a persistent demo, set
  `DATABASE_URL` to Postgres.
- **Background threads don't persist** on serverless; scheduled protector
  jobs run opportunistically per instance. Fine for a demo.
- **Routing:** unknown non-API paths fall back to `index.html` (SPA
  routing); unknown `/api/*` paths return JSON 404s as before.
- Admin reseed is available in-app via POST `/api/demo/reset`.
