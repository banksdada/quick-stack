#!/usr/bin/env bash
# Scheduled off-server database backup (global_test.md #9) — template copy.
# Adapt DB settings per app, then schedule nightly (Coolify cron / crontab).
#
# Usage: bash scripts/backup-db.sh
# Postgres: DATABASE_URL or PGHOST/PGPORT/PGDATABASE/PGUSER/PGPASSWORD set.
# SQLite:   DB_FILE=/path/to/app.db (default ./app.db).
# Env: BACKUP_DIR (default backups/), BACKUP_RCLONE_REMOTE (e.g.
#      r2:backups/myapp — ships off-server), BACKUP_RETENTION_DAYS (14).
set -euo pipefail
cd "$(dirname "$0")/.."

BACKUP_DIR="${BACKUP_DIR:-backups}"
RETENTION_DAYS="${BACKUP_RETENTION_DAYS:-14}"
mkdir -p "$BACKUP_DIR"
STAMP="$(date +%Y%m%d-%H%M%S)"

if [ -n "${DATABASE_URL:-}" ] || [ -n "${PGHOST:-}" ]; then
  OUT="$BACKUP_DIR/backup-$STAMP.dump"
  pg_dump --format=custom --no-owner --file="$OUT"
else
  DB_FILE="${DB_FILE:-./app.db}"
  OUT="$BACKUP_DIR/backup-$STAMP.sqlite3"
  sqlite3 "$DB_FILE" ".backup '$OUT'"
fi

ln -sf "$(basename "$OUT")" "$BACKUP_DIR/latest"
echo "backup written: $OUT ($(du -h "$OUT" | cut -f1))"

if [ -n "${BACKUP_RCLONE_REMOTE:-}" ]; then
  rclone copy "$OUT" "$BACKUP_RCLONE_REMOTE" --include "backup-*"
  echo "off-server copy: $BACKUP_RCLONE_REMOTE"
else
  echo "WARNING: BACKUP_RCLONE_REMOTE unset — backup is ON this server only." >&2
fi

find "$BACKUP_DIR" -name 'backup-*' -mtime +"$RETENTION_DAYS" -delete
