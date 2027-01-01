#!/bin/sh
# Creates the disk of the nodes with Macaroni OS Terragon, Incus or LXD, and OVN, with root:
# PLATFORM=incus|lxd build.sh <directory with the binaries and the services> <output directory>
#
# anise installs the packages in a directory, that becomes the disk of the machines.
# The kernel and its initramfs remain also outside: QEMU starts them without a bootloader.
set -e
files=$1 out=$2 dir=$(cd "$(dirname "$0")" && pwd)
root=$out/root kernel=6.12 platform=${PLATFORM:-incus}
repos=${ANISE_REPOS:-/etc/anise/repos.conf.d}
mkdir -p "$root/var/cache/anise" "$root/etc/anise/repos.conf.d" "$root/var/log"
for r in geaaru-repo-index macaroni-commons-dev macaroni-terragon-dev mark; do
	cp "$repos/$r.yml" "$root/etc/anise/repos.conf.d/"
done
cat > "$out/anise.yml" <<EOF
general: {same_owner: true}
system: {rootfs: "$root", database_path: /var/cache/anise, database_engine: boltdb, pkgs_cache_path: packages}
solver: {implementation: solverv2}
repos_confdir: ["$root/etc/anise/repos.conf.d"]
config_from_host: true
EOF
anise="anise --config $out/anise.yml"
# The web interface, only for Incus.
ui=
[ "$platform" != incus ] || ui=www-apps/incus-ui
$anise repo update
# What the finalizers of these packages do is below.
$anise install -y --skip-finalizers "app-emulation/$platform" $ui $(grep -v '^#' "$dir/packages")
$anise cleanup

[ -e "$root/bin/sh" ] || ln -s bash "$root/bin/sh"
[ -e "$root/usr/bin/awk" ] || ln -s gawk "$root/usr/bin/awk"
for v in "$root"/lib/modules/*; do depmod -b "$root" "${v##*/}"; done
cp "$root"/boot/kernel-*-$kernel.* "$out/kernel"
cp "$root"/boot/initramfs-*-$kernel.* "$out/initramfs"

# The libraries of gcc, as gcc-config does.
echo /usr/lib/gcc/x86_64-pc-linux-gnu/12.3.0 > "$root/etc/ld.so.conf"
ldconfig -r "$root"

# The configuration of the system, equal for all the nodes.
mkdir -p "$root/proc" "$root/sys" "$root/dev" "$root/run" "$root/tmp" "$root/root" "$root/home"
chmod 1777 "$root/tmp"
for f in passwd group shadow; do cp "$root/usr/share/baselayout/$f" "$root/etc/"; done
case $platform in
lxd) groups="lxd lxd-admin" ;;
incus) groups="incus incus-admin" ;;
esac
for g in $groups; do grep -q "^$g:" "$root/etc/group" || chroot "$root" groupadd -r $g; done
chmod 600 "$root/etc/shadow"
cp -r "$dir/etc/." "$root/etc/"
[ -z "$ui" ] || echo 'INCUSD_UI="/usr/share/incus-ui"' >> "$root/etc/conf.d/incus"
# The ids of the unprivileged containers.
mv "$root/etc/subid" "$root/etc/subuid"
cp "$root/etc/subuid" "$root/etc/subgid"
mkdir -p "$root/etc/runlevels"
cp -r "$root/usr/share/openrc/runlevels/." "$root/etc/runlevels/"
enable() { ln -sf "/etc/init.d/$1" "$root/etc/runlevels/$2/$1"; }
ln -sf netif.tmpl "$root/etc/init.d/netif.eth0"
for s in udev udev-trigger; do enable $s sysinit; done
for s in netif.eth0 power-button mottainai-pawaanpu; do enable $s default; done

install -m 0755 "$dir/ovn-node" "$files/mottainai-pawaanpu" "$files/pawaanpuctl" "$root/usr/bin/"
install -m 0755 "$files/mottainai-pawaanpu.initd" "$root/etc/init.d/mottainai-pawaanpu"
install -d -m 0755 "$root/etc/mottainai-pawaanpu"
install -d -m 0700 "$root/etc/mottainai-pawaanpu/tls"
install -m 0600 "$dir/config.yml" "$root/etc/mottainai-pawaanpu/config.yml"

# A file system without partitions: only root is in the disk. disk.raw isn't necessary after.
rm -f "$out/disk.raw"
truncate -s 8G "$out/disk.raw"
mkfs.ext4 -q -L terragon -d "$root" "$out/disk.raw"
qemu-img convert -c -o compression_type=zstd -O qcow2 "$out/disk.raw" "$out/terragon-$platform.qcow2"
rm "$out/disk.raw"
qemu-img info "$out/terragon-$platform.qcow2"
