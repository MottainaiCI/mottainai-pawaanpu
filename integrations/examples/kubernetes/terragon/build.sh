#!/bin/sh
# Creates the disk of the nodes with Macaroni OS Terragon and Kubernetes, with root:
# build.sh <directory with the binaries and the services> <output directory>
#
# anise installs the packages in a directory, that becomes the disk of the machines.
# The kernel and its initramfs remain also outside: QEMU starts them without a bootloader.
# To have a disk that starts by itself, execute bootloader.sh later.
set -e
files=$1 out=$2 dir=$(cd "$(dirname "$0")" && pwd)
root=$out/root kernel=6.12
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
$anise repo update
# The two finalizers of these packages are the link and the depmod below.
$anise install -y --skip-finalizers $(grep -v '^#' "$dir/packages")
$anise cleanup

[ -e "$root/bin/sh" ] || ln -s bash "$root/bin/sh"
[ -e "$root/usr/bin/awk" ] || ln -s gawk "$root/usr/bin/awk"
for v in "$root"/lib/modules/*; do depmod -b "$root" "${v##*/}"; done
cp "$root"/boot/kernel-*-$kernel.* "$out/kernel"
cp "$root"/boot/initramfs-*-$kernel.* "$out/initramfs"

# The configuration of the system, equal for all the nodes.
mkdir -p "$root/proc" "$root/sys" "$root/dev" "$root/run" "$root/tmp" "$root/root" "$root/home"
chmod 1777 "$root/tmp"
for f in passwd group shadow; do cp "$root/usr/share/baselayout/$f" "$root/etc/"; done
chmod 600 "$root/etc/shadow"
cp -r "$dir/etc" "$root/"
mkdir -p "$root/etc/cni/net.d" # git does not keep it.
# It has priority over sysctl.d.
sed -i "/^net.ipv4.ip_forward/d" "$root/etc/sysctl.conf"
mkdir -p "$root/etc/runlevels"
cp -r "$root/usr/share/openrc/runlevels/." "$root/etc/runlevels/"
enable() { ln -sf "/etc/init.d/$1" "$root/etc/runlevels/$2/$1"; }
ln -sf netif.tmpl "$root/etc/init.d/netif.eth0"
for s in udev udev-trigger; do enable $s sysinit; done
for s in netif.eth0 containerd power-button mottainai-pawaanpu; do enable $s default; done

install -m 0755 "$dir/k8s-node" "$files/mottainai-pawaanpu" "$files/pawaanpuctl" "$root/usr/bin/"
install -m 0755 "$files/mottainai-pawaanpu.initd" "$root/etc/init.d/mottainai-pawaanpu"
install -d -m 0755 "$root/etc/mottainai-pawaanpu"
# kube-ovn 1.17 and ovn-kubernetes 1.4 are for OVN 26.03, where this value is mandatory.
sed -i '/"outport"/,/"max"/s/"min": 0/"min": 1/' "$root/usr/share/ovn/ovn-nb.ovsschema"
# What the networks with OVN create in the cluster: the types come from their sources.
mkdir -p "$root/usr/share/k8s-node" "$root/etc/modules-load.d"
cp -r "$dir/kube-ovn" "$dir/ovn-kubernetes" "$root/usr/share/k8s-node/"
types() { # types <network> <url> <sha256> <files in the archive>
	[ -e "$out/$1.tgz" ] || curl -sSfL -o "$out/$1.tgz" "$2"
	echo "$3  $out/$1.tgz" | sha256sum -c --quiet
	tar -xzf "$out/$1.tgz" -C "$root/usr/share/k8s-node/$1" --transform 's|.*/||' --no-same-owner --wildcards "*/$4"
}
types kube-ovn https://github.com/kubeovn/kube-ovn/archive/refs/tags/v1.17.5.tar.gz \
	38ea3189220277f922f33617419b370346e4f44c8871a859d2e8b2f25a55bccf charts/kube-ovn/templates/kube-ovn-crd.yaml
sed -i '/^{{/d' "$root/usr/share/k8s-node/kube-ovn/kube-ovn-crd.yaml"
types ovn-kubernetes https://github.com/ovn-kubernetes/ovn-kubernetes/archive/refs/tags/v1.4.0.tar.gz \
	c807488a6cf9b3d690fcb61d8c607ffbe455f5d7bf28a85c3031ff327d3b935e "helm/ovn-kubernetes/crds/*.yaml"
install -d -m 0700 "$root/etc/mottainai-pawaanpu/tls"
install -m 0600 "$dir/../config.yml" "$root/etc/mottainai-pawaanpu/config.yml"

# A file system without partitions: only root is in the disk. disk.raw isn't necessary after.
truncate -s 12G "$out/disk.raw"
mkfs.ext4 -q -L terragon -d "$root" "$out/disk.raw"
qemu-img convert -c -o compression_type=zstd -O qcow2 "$out/disk.raw" "$out/terragon.qcow2"
qemu-img info "$out/terragon.qcow2"
