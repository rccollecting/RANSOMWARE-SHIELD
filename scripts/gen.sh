#!/usr/bin/env bash
# Single entry point for contract code generation (CI and local).
# Go types: oapi-codegen (pinned in contracts/tools/go.mod). TS types: openapi-typescript (pinned devDependency).
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
spec="$root/contracts/openapi/shield.v1.yaml"

(cd "$root/contracts/tools" && GOWORK=off go tool oapi-codegen \
  -config ../oapi-codegen.yaml "$spec")

mkdir -p "$root/contracts/gen/ts"
(cd "$root" && corepack pnpm exec openapi-typescript "$spec" -o contracts/gen/ts/shield.v1.d.ts)

# Normalize line endings so the drift check is stable across OSes.
sed -i 's/\r$//' "$root/contracts/gen/go/contracts.gen.go" "$root/contracts/gen/ts/shield.v1.d.ts"
