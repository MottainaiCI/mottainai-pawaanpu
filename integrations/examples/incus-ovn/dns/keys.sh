#!/bin/bash
# A key for each zone of Incus, for named.conf: keys.sh <zone>... > keys.conf
# With each key, on stderr, the command that gives it to Incus.
for zone; do
	secret=$(head -c 32 /dev/urandom | base64)
	printf 'key "%s_ns." { algorithm hmac-sha256; secret "%s"; };\n' "$zone" "$secret"
	echo "incus network zone set $zone peers.ns.address=10.78.0.53 peers.ns.key=$secret" >&2
done
