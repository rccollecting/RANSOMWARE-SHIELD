#!/usr/bin/env bash
# 1.34.6: with SHIELD_ENV=production and the master key as a plain environment
# variable, the api container must refuse to start and name the variable.
# CI-only: needs the shieldd image (docker compose build api) and a populated
# deploy/.env and deploy/secrets/. Usage: bash deploy/test/prod-refuses-env-secret.sh
set -uo pipefail
cd "$(dirname "$0")/.."

# A syntactically valid key; throwaway, never a real one.
fake_key="$(head -c 32 /dev/zero | base64)"

out="$(docker compose -f docker-compose.yml run --rm --no-deps \
  -e SHIELD_ENV=production \
  -e SHIELD_MASTER_KEY="$fake_key" \
  api 2>&1)"
code=$?

if [ "$code" -eq 0 ]; then
  echo "FAIL: api started with the master key in the environment" >&2
  exit 1
fi
if ! printf '%s' "$out" | grep -q 'SHIELD_MASTER_KEY is set in the environment'; then
  echo "FAIL: api exited ($code) but did not name SHIELD_MASTER_KEY:" >&2
  printf '%s\n' "$out" >&2
  exit 1
fi
if printf '%s' "$out" | grep -qF "$fake_key"; then
  echo "FAIL: the secret value leaked into the output" >&2
  exit 1
fi
echo "ok: api refused to start with SHIELD_MASTER_KEY in the environment"
