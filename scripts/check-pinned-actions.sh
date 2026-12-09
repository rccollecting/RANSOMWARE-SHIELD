#!/usr/bin/env bash
# Fails if any `uses:` in the given workflow files (or .github/workflows by
# default) is not pinned to a full 40-hex commit SHA. Local actions (./) are
# allowed. docker:// references must carry a sha256 digest.
set -u

if [ "$#" -gt 0 ]; then
  files=("$@")
else
  shopt -s nullglob
  files=(.github/workflows/*.yml .github/workflows/*.yaml .github/actions/*/action.yml)
fi

bad=0
for f in "${files[@]}"; do
  while IFS= read -r hit; do
    lineno="${hit%%:*}"
    text="${hit#*:}"
    ref="$(printf '%s' "$text" | sed -E 's/^[[:space:]]*(-[[:space:]]+)?uses:[[:space:]]*//; s/[[:space:]]+#.*$//; s/^["'\'']//; s/["'\'']$//')"
    case "$ref" in
      ./*) continue ;;
      docker://*@sha256:????????????????????????????????????????????????????????????????) continue ;;
    esac
    if printf '%s' "$ref" | grep -Eq '@[0-9a-f]{40}$'; then
      continue
    fi
    echo "$f:$lineno: action not pinned to a full commit SHA: $ref" >&2
    bad=1
  done < <(grep -nE '^[[:space:]]*(-[[:space:]]+)?uses:' "$f")
done

exit "$bad"
