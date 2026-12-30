#!/bin/sh
# Generic build on a runtime, for any CI/CD system:
#
#   pawaanpu-build.sh <command>...
#
# The connection is defined by the PAWAANPU_* variables of pawaanpuctl. Options:
#   BUILD_SOURCES      directory to send (default .)
#   BUILD_ARTIFACTS    path of the workspace to collect, also if the build fails
#   BUILD_OUTPUT       local directory for the artifacts (default ./artifacts)
#   BUILD_ENV          names of the variables to send, separated by spaces
#   BUILD_SECRETS      names of the variables with credentials, sent as secrets
#   BUILD_TIMEOUT      max duration (default 1h)
# The exit code is that of the command.
set -eu

[ $# -gt 0 ] || { echo "usage: $0 <command>..." >&2; exit 2; }
tmp=$(mktemp -d)
ws=$(pawaanpuctl workspace create "ci-$$")
# The workspace is removed also if the job is cancelled.
cleanup() {
	trap - EXIT INT TERM
	rm -rf "$tmp"
	pawaanpuctl workspace remove --force "$ws" || true
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

pawaanpuctl upload "$ws" "${BUILD_SOURCES:-.}" .

command_line=$#
for name in ${BUILD_ENV:-}; do
	set -- "$@" --env "$name"
done
umask 077
for name in ${BUILD_SECRETS:-}; do
	# From a file, so the value isn't visible on the process list.
	eval "printf %s \"\${$name}\"" > "$tmp/$name"
	set -- "$@" --secret-env "$name=$tmp/$name"
done
# Move the command after the options.
while [ "$command_line" -gt 0 ]; do
	first=$1; shift
	if [ -z "${separator:-}" ]; then
		set -- "$@" --max-duration "${BUILD_TIMEOUT:-1h}" --
		separator=1
	fi
	set -- "$@" "$first"
	command_line=$((command_line - 1))
done

code=0
pawaanpuctl run "$ws" "$@" || code=$?
if [ -n "${BUILD_ARTIFACTS:-}" ]; then
	pawaanpuctl fetch "$ws" "$BUILD_ARTIFACTS" "${BUILD_OUTPUT:-artifacts}" || [ $code -ne 0 ]
fi
exit $code
