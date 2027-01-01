#!/bin/bash
# The web interface of Incus, of the package www-apps/incus-ui: on each node, one at a time.
# It's on the same port of the API, and accepts the same certificates.
. ./env
ui=/usr/share/incus-ui conf=/etc/conf.d/incus
[ $platform = incus ] || { echo "ui.sh: only for Incus" >&2; exit 1; }
[ -e $ui/index.html ] || { echo "ui.sh: install www-apps/incus-ui" >&2; exit 1; }
grep -qx "INCUSD_UI=\"$ui\"" $conf && exit 0
sed -i '/^INCUSD_UI=/d' $conf
echo "INCUSD_UI=\"$ui\"" >> $conf
# Incus reads it at the start. With restart the containers continue.
if rc-service -q incus status; then
	rc-service incus restart </dev/null >/tmp/incus-ui.log 2>&1 || { cat /tmp/incus-ui.log; exit 1; }
	timeout 60 $ready
fi
