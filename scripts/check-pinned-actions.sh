#!/usr/bin/env bash
# Falla si algún `uses:` de los workflows no apunta a un SHA completo de 40
# hex (design §18.7). Las acciones locales (./...) y docker:// se ignoran.
set -euo pipefail

dir="${1:-.github/workflows}"
fail=0
while IFS= read -r line; do
  file="${line%%:*}"
  ref="$(printf '%s' "$line" | sed -E 's/.*uses:[[:space:]]*["'\'']?([^"'\''[:space:]#]+).*/\1/')"
  case "$ref" in
    ./*|docker://*) continue ;;
  esac
  if ! printf '%s' "$ref" | grep -Eq '@[0-9a-f]{40}$'; then
    echo "::error file=${file}::acción sin fijar por SHA: ${ref}"
    fail=1
  fi
done < <(grep -RHn --include='*.yml' --include='*.yaml' -E '^[[:space:]-]*uses:' "$dir" || true)

if [ "$fail" -ne 0 ]; then
  echo "Fijá cada acción a un SHA completo con el tag en un comentario." >&2
  exit 1
fi
echo "OK: todas las acciones están fijadas por SHA."
