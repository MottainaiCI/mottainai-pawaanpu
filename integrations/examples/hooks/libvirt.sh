#!/bin/sh
# Hook of pawaanpu-hostd for libvirt, for all the actions.
#   <script> <guest>, with the action in PAWAANPU_ACTION
set -eu
export LIBVIRT_DEFAULT_URI="${LIBVIRT_DEFAULT_URI:-qemu:///system}"
case $PAWAANPU_ACTION in
start) virsh start "$1" ;;
stop)
	# The shutdown is only a request to the system of the guest.
	virsh shutdown "$1"
	i=0
	while [ "$(LC_ALL=C virsh domstate "$1" | head -n 1)" != "shut off" ]; do
		i=$((i + 1))
		[ $i -le 60 ] || { virsh destroy "$1"; break; } # The power off: the disks remain.
		sleep 1
	done
	;;
reboot) virsh reboot "$1" ;;
pause) virsh suspend "$1" ;;
resume) virsh resume "$1" ;;
*) echo "action $PAWAANPU_ACTION not supported" >&2; exit 2 ;;
esac
