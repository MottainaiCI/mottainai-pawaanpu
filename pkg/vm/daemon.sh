# Hook daemon: it installs only what is missing. The files are $HOOK.f1 (the
# daemon), f2 and f3 (systemd), f4 (OpenRC) and f5 (the configuration).
bin=/usr/bin/mottainai-pawaanpu user=mottainai-pawaanpu
label() { ! command -v restorecon >/dev/null || restorecon "$1"; }
missing() {
	[ ! -e "$2" ] || { echo "$2 already available"; return 0; }
	mkdir -p "${2%/*}"
	cp "$1" "$2"
	chmod "$3" "$2"
	label "$2"
}

missing "$HOOK.f1" $bin 0755
$bin --version

# The certificates arrive from the device fw_cfg. The kernel of the cloud images
# of Ubuntu has its module in another package, that a new version of the kernel
# wouldn't install: without the certificates the machine isn't reachable, so the
# version is blocked.
modules() {
	modprobe qemu_fw_cfg && { [ $transport != vsock ] || modprobe vmw_vsock_virtio_transport; }
}
if ! modules; then
	extra=linux-modules-extra-$(uname -r)
	export DEBIAN_FRONTEND=noninteractive
	if command -v apt-get >/dev/null && apt-get -q update && apt-cache show "$extra" >/dev/null; then
		apt-get -q -y install --no-install-recommends "$extra"
		apt-mark hold $(dpkg-query -W -f '${db:Status-Abbrev} ${Package}\n' 'linux-image-*' 'linux-virtual*' 'linux-generic*' | sed -n 's/^ii *//p')
	fi
	if ! modules; then
		echo "the kernel $(uname -r) hasn't the modules qemu_fw_cfg and, for transport: vsock, vmw_vsock_virtio_transport"
		exit 1
	fi
fi

if ! id $user >/dev/null 2>&1; then
	nologin=$(command -v nologin || echo /bin/false)
	if command -v useradd >/dev/null; then
		useradd --system --user-group --shell "$nologin" $user
	else
		addgroup -S $user
		adduser -S -D -H -s "$nologin" -G $user $user
	fi
fi

mkdir -p /etc/mottainai-pawaanpu/tls
chmod 0700 /etc/mottainai-pawaanpu/tls
missing "$HOOK.f5" /etc/mottainai-pawaanpu/config.yml 0600

if [ -d /run/systemd/system ]; then
	units=/usr/lib/systemd/system
	[ -d $units ] || units=/lib/systemd/system
	[ -e /etc/systemd/system/mottainai-pawaanpu.service ] || missing "$HOOK.f2" $units/mottainai-pawaanpu.service 0644
	[ -e /etc/systemd/system/pawaanpu-provision.service ] || missing "$HOOK.f3" $units/pawaanpu-provision.service 0644
	systemctl daemon-reload
	systemctl enable pawaanpu-provision.service mottainai-pawaanpu.service
elif [ -x /sbin/openrc-run ]; then
	missing "$HOOK.f4" /etc/init.d/mottainai-pawaanpu 0755
	conf=/etc/conf.d/mottainai-pawaanpu
	grep -qs '^PAWAANPU_PROVISION="*yes' $conf || echo 'PAWAANPU_PROVISION="yes"' >> $conf
	rc-update add mottainai-pawaanpu default
else
	echo "systemd or OpenRC is needed"
	exit 1
fi
