#!/usr/bin/env bash
# CivicShield automated backup: PostgreSQL dump + /data volume archive.
# Usage: sudo ./backup.sh [backup-dir]   (default /var/backups/civicshield)
# Retention: BACKUP_RETENTION_DAYS (default 14). Safe to run from cron/systemd timer.
set -euo pipefail

ROOT="${CIVICSHIELD_ROOT:-/home/ubuntu/civicshield}"
DEST="${1:-${CIVICSHIELD_BACKUP_DIR:-/var/backups/civicshield}}"
RETENTION="${BACKUP_RETENTION_DAYS:-14}"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"

cd "$ROOT"
if [[ -f .env ]]; then
  set -a
  # shellcheck disable=SC1091
  . ./.env
  set +a
fi
PGUSER="${POSTGRES_USER:-civicshield}"
PGDB="${POSTGRES_DB:-civicshield}"
POSTGRES_IMAGE="${CIVICSHIELD_POSTGRES_IMAGE:-postgres:16-alpine}"
DATA_VOLUME="${CIVICSHIELD_DATA_VOLUME:-civicshield-data}"

install -d -m 700 "$DEST"
exec 9>"$DEST/.backup.lock"
if ! flock -n 9; then
  echo "backup already running" >&2
  exit 0
fi

TMP_DB="$DEST/.db-$STAMP.sql.gz.tmp"
TMP_DATA="$DEST/.data-$STAMP.tar.gz.tmp"
trap 'rm -f "$TMP_DB" "$TMP_DATA"' EXIT

echo "[$STAMP] dumping PostgreSQL database $PGDB"
docker compose exec -T postgres pg_dump -U "$PGUSER" -d "$PGDB" --clean --if-exists --no-owner \
  | gzip -9 > "$TMP_DB"
mv "$TMP_DB" "$DEST/db-$STAMP.sql.gz"

if docker volume inspect "$DATA_VOLUME" >/dev/null 2>&1; then
  echo "[$STAMP] archiving Docker volume $DATA_VOLUME"
  docker run --rm \
    -v "$DATA_VOLUME":/data:ro \
    -v "$DEST":/backup \
    "$POSTGRES_IMAGE" tar czf "/backup/.data-$STAMP.tar.gz.tmp" -C /data . 2>/dev/null || true
  if [[ -f "$DEST/.data-$STAMP.tar.gz.tmp" ]]; then
    mv "$DEST/.data-$STAMP.tar.gz.tmp" "$DEST/data-$STAMP.tar.gz"
  else
    rm -f "$DEST/.data-$STAMP.tar.gz.tmp"
  fi
fi

# Integrity check: gzip must be valid and dump non-empty.
gzip -t "$DEST/db-$STAMP.sql.gz"
if [[ ! -s "$DEST/db-$STAMP.sql.gz" ]]; then
  echo "database dump is empty" >&2
  rm -f "$DEST/db-$STAMP.sql.gz"
  exit 1
fi

find "$DEST" -maxdepth 1 -type f \( -name 'db-*.sql.gz' -o -name 'data-*.tar.gz' \) \
  -mtime +"$RETENTION" -delete

echo "[$STAMP] backup complete: $(du -h "$DEST/db-$STAMP.sql.gz" | cut -f1) database, retention ${RETENTION}d"
ls -1t "$DEST" | head -n 6
