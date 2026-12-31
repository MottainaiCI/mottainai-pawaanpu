#!/bin/sh
# Hook of pawaanpu-hostd for Incus, for all the actions. Use INCUS=lxc for LXD.
#   <script> <guest>, with the action in PAWAANPU_ACTION
set -eu
incus=${INCUS:-incus}
case $PAWAANPU_ACTION in
start) "$incus" start "$1" ;;
stop)
	# The stop of an ephemeral instance deletes it.
	config=$("$incus" config show "$1")
	if echo "$config" | grep -qx 'ephemeral: true'; then
		echo "$1 is ephemeral: the stop would delete it" >&2
		exit 3
	fi
	"$incus" stop --timeout 60 "$1" || "$incus" stop --force "$1"
	;;
reboot) "$incus" restart --timeout 60 "$1" ;;
pause) "$incus" pause "$1" ;;
resume)
	# LXD resumes an instance with start.
	case $incus in *lxc) "$incus" start "$1" ;; *) "$incus" resume "$1" ;; esac
	;;
*) echo "action $PAWAANPU_ACTION not supported" >&2; exit 2 ;;
esac
