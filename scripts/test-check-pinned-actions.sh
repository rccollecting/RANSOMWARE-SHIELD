#!/usr/bin/env bash
# Test for check-pinned-actions.sh: must fail on unpinned.yml and pass on pinned.yml.
set -u
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
check="$here/check-pinned-actions.sh"
fail=0

if "$check" "$here/testdata/workflows/unpinned.yml" >/dev/null 2>&1; then
  echo "FAIL: unpinned.yml should be rejected" >&2
  fail=1
fi
if ! "$check" "$here/testdata/workflows/pinned.yml" >/dev/null 2>&1; then
  echo "FAIL: pinned.yml should be accepted" >&2
  fail=1
fi
[ "$fail" -eq 0 ] && echo "ok: check-pinned-actions behaves as expected"
exit "$fail"
