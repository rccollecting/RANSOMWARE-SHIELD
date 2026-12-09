#!/bin/sh
# Backup diario de Postgres con pg_dump -Fc (design §2). Corre en el
# contenedor pg-backup. Retención: BACKUP_RETENTION_DAYS (default 14).
# Restore: docs/runbooks/restore.md.
set -eu

: "${BACKUP_TIME:=03:15}"
: "${BACKUP_RETENTION_DAYS:=14}"
PGPASSWORD="$(cat "${PGPASSWORD_FILE}")"
export PGPASSWORD

backup_now() {
  ts="$(date -u +%Y%m%d-%H%M%S)"
  out="/backups/shield-${ts}.dump"
  echo "backup: iniciando ${out}"
  if pg_dump -Fc -f "${out}.tmp"; then
    mv "${out}.tmp" "${out}"
    echo "backup: listo ${out} ($(du -h "${out}" | cut -f1))"
  else
    rm -f "${out}.tmp"
    echo "backup: FALLÓ" >&2
  fi
  find /backups -name 'shield-*.dump' -mtime "+${BACKUP_RETENTION_DAYS}" -print -delete
}

if [ "${1:-}" = "now" ]; then
  backup_now
  exit 0
fi

while true; do
  now="$(date -u +%s)"
  target="$(date -u -d "$(date -u +%Y-%m-%d) ${BACKUP_TIME}" +%s 2>/dev/null || date -u -D '%Y-%m-%d %H:%M' -d "$(date -u +%Y-%m-%d) ${BACKUP_TIME}" +%s)"
  if [ "${target}" -le "${now}" ]; then
    target=$((target + 86400))
  fi
  sleep $((target - now))
  backup_now
done
