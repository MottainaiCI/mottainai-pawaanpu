#!/bin/sh
# Creates the missing certificates on your computer: pki.sh <client> <node>...
# They are in common/pki, that git ignores. The key of the CA never leaves it.
set -e
umask 077
cd "$(dirname "$0")"
pki="${PAWAANPUCTL:-pawaanpuctl} pki -d pki"
mkdir -p pki
[ -e pki/ca.crt ] || $pki ca
[ -e "pki/$1.crt" ] || $pki client "$1"
shift
for node in "$@"; do
	[ -e "pki/$node/server.crt" ] && continue
	mkdir -p "pki/$node"
	# The name of the files, then the name that the client verifies.
	$pki server "$node" "$node"
	mv "pki/$node.crt" "pki/$node/server.crt"
	mv "pki/$node.key" "pki/$node/server.key"
done
