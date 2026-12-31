# Executed by cloud-init, as root, in the temporary machine of Images.prepare.
# The output is written at the end on the disk pawaanpu-result, read by the host:
# the serial console is closed by the services of the login.
export HOME=/root PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
dir=/run/pawaanpu-setup log=/run/pawaanpu-setup.log
exec > $log 2>&1 < /dev/null
finish() {
	for b in /sys/block/vd*; do
		if [ "$(cat "$b/serial" 2>/dev/null)" = pawaanpu-result ]; then
			tail -c 1000000 $log > "/dev/${b##*/}"
			sync
		fi
	done
}
trap finish EXIT

result() { printf '\n%s %s\n' '@TOKEN@' "$*"; }
fail() { result failed "$name"; exit 1; }

# begin <id> <name> <with a condition>
begin() {
	id=$1 name=$2 skip=
	if [ "$3" = true ] && (cd / && sh "$dir/$id.if"); then
		skip=1
		result skipped "$name"
	fi
}
# copy <file> <path> <mode>
copy() {
	[ -z "$skip" ] || return 0
	mkdir -p "${2%/*}/" && cp "$dir/$1" "$2" && chmod "$3" "$2" || fail
	! command -v restorecon >/dev/null || restorecon "$2"
}
commands() {
	[ -z "$skip" ] || return 0
	(cd / && HOOK="$dir/$id" sh -e "$dir/$id.run") || fail
}

@CALLS@
# Every machine is a new instance for cloud-init, that at the first boot
# configures its network, its keys of ssh and the size of its disk.
name=cloud-init
seed=/var/lib/cloud/seed/nocloud
mkdir -p $seed || fail
[ -f $seed/user-data ] || echo '#cloud-config' > $seed/user-data || fail
[ -f $seed/meta-data ] || echo 'instance-id: pawaanpu' > $seed/meta-data || fail
rm -f /etc/ssh/ssh_host_*
[ ! -f /etc/machine-id ] || : > /etc/machine-id
sync
result ok
