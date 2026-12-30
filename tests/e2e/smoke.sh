#!/usr/bin/env bash
# Copyright © 2026 Mottainai
# See AUTHORS and LICENSE for the license details and contributors.
#
# Verify a running runtime, i.e. inside a virtual machine, with pawaanpuctl.
# The connection is defined by the PAWAANPU_* variables:
#
#   PAWAANPU_ENDPOINT=vsock:105 PAWAANPU_CERT=alice.crt PAWAANPU_KEY=alice.key \
#     PAWAANPU_CA=ca.crt tests/e2e/smoke.sh [path of pawaanpuctl]

set -euo pipefail

ctl="${1:-pawaanpuctl}"
tmp="$(mktemp -d)"
ws=""
cleanup() {
  [ -z "${ws}" ] || "${ctl}" workspace remove --force "${ws}" || true
  rm -rf "${tmp}"
}
trap cleanup EXIT
fail() { echo "FAILED: $*" >&2; exit 1; }

"${ctl}" health
ws="$("${ctl}" workspace create smoke-test)"

mkdir -p "${tmp}/src/dir"
head -c 20000000 /dev/urandom > "${tmp}/src/dir/random"
sum="$(sha256sum < "${tmp}/src/dir/random")"
"${ctl}" upload "${ws}" "${tmp}/src" src
[ "$("${ctl}" run "${ws}" -- sh -c 'sha256sum < src/dir/random')" = "${sum}" ] || fail "upload"
"${ctl}" fetch "${ws}" src "${tmp}/out"
[ "$(sha256sum < "${tmp}/out/dir/random")" = "${sum}" ] || fail "fetch"

code=0
"${ctl}" run "${ws}" -- sh -c 'exit 7' || code=$?
[ "${code}" = 7 ] || fail "exit code ${code}"
[ "$(echo input | "${ctl}" run -i "${ws}" -- cat)" = input ] || fail "stdin"

id="$("${ctl}" run -d "${ws}" -- sleep 300)"
"${ctl}" cancel "${id}"
"${ctl}" events --replay --execution "${id}" | grep -q execution.cancelled || fail "events"
echo "OK"
