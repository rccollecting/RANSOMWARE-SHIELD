#!/usr/bin/env bash
# Test del chequeo de fijación: debe fallar con unpinned y pasar con pinned.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"

if bash "$here/check-pinned-actions.sh" "$here/testdata/workflows/unpinned" >/dev/null 2>&1; then
  echo "FALLO: unpinned.yml debía rechazarse" >&2
  exit 1
fi
bash "$here/check-pinned-actions.sh" "$here/testdata/workflows/pinned" >/dev/null
echo "OK: check-pinned-actions se comporta como se espera."
