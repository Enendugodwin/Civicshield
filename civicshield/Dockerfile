# syntax=docker/dockerfile:1
# CivicShield full-stack image: FastAPI API + built React/Vite dashboard.
# Build context is the civicshield/ directory (this file's directory).

# ---- Stage 1: build the frontend ----
FROM node:20-bookworm-slim AS frontend-build
WORKDIR /build/frontend
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY frontend/ ./
RUN npm run build

# ---- Stage 2: FastAPI runtime (serves /api/* and the built UI) ----
FROM python:3.12-slim-bookworm AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PYTHONPATH=/app/backend:/app \
    CIVICSHIELD_DATA_DIR=/data \
    DATABASE_URL=postgresql+psycopg://civicshield:civicshield@postgres:5432/civicshield \
    CIVICSHIELD_AUTO_SEED=0 \
    CIVICSHIELD_AI_PROVIDER=deepseek

WORKDIR /app

# Non-root runtime user; /data is the only writable path (mounted volume).
RUN groupadd --gid 10001 civicshield \
    && useradd --uid 10001 --gid civicshield --no-create-home --shell /usr/sbin/nologin civicshield \
    && mkdir -p /data \
    && chown -R civicshield:civicshield /data

COPY backend/requirements.txt /app/backend/requirements.txt
RUN pip install --no-cache-dir -r /app/backend/requirements.txt

COPY backend/ /app/backend/
# Root-level engine modules imported by backend/app (baseline_guard, impact_engine)
# and the shared AVDS agent spec/crypto package used by the control plane.
COPY baseline_guard.py impact_engine.py /app/
COPY avds_agent/ /app/avds_agent/
COPY deploy/agent/ /app/deploy/agent/
COPY --from=frontend-build /build/frontend/dist /app/frontend/dist
RUN chown -R root:root /app && chmod -R a-w /app

# uvicorn resolves `app.main` from /app/backend.
WORKDIR /app/backend
USER civicshield
EXPOSE 8000
VOLUME ["/data"]

HEALTHCHECK --interval=30s --timeout=5s --start-period=25s --retries=3 \
  CMD python -c "import sys, urllib.request; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/api/health', timeout=4).status == 200 else 1)"

# One worker on purpose: SQLite + in-process protector scheduler threads.
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--workers", "1", "--proxy-headers", "--forwarded-allow-ips", "*"]
