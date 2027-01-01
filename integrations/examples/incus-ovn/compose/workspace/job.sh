#!/bin/sh
# In the workspace: job.sh <command of lxd-compose>, i.e. job.sh apply pawaanpu.
set -e
cd "$(dirname "$0")"
# The place of the certificate and of the remotes, that remains in the workspace.
export HOME="$PWD/home"
export PATH="$PWD/programs:$PATH"
mkdir -p "$HOME"
client=incus
command -v incus > /dev/null || client=lxc
if ! $client remote list -f csv 2> /dev/null | grep -q '^cluster[ ,]'; then
	# The token is valid only once.
	$client remote add cluster "$(cat "$PAWAANPU_SECRETS_DIR/token")"
fi
$client remote switch cluster
$client project switch ci
cd lxd-compose
exec lxd-compose --lxd-config-dir "$HOME/.config/$client" --render-default ../render.yml "$@"
