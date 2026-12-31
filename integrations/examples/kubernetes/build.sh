#!/bin/sh
# Creates the image of the nodes of a small Kubernetes cluster:
# build.sh <directory with the binaries and the services> <image>
set -e
files=$1 image=$2 dir=$(dirname "$0")
k3s=v1.37.4+k3s1
ubuntu=https://cloud-images.ubuntu.com/resolute/current

# get <url of the directory> <file> <file with the checksums>
get() {
	curl -sSfL -o "$2" "$1/$2"
	curl -sSfL "$1/$3" | grep "[ *]$2\$" | sha256sum -c
}
get $ubuntu resolute-server-cloudimg-amd64.img SHA256SUMS
get "https://github.com/k3s-io/k3s/releases/download/$(echo $k3s | sed 's/+/%2B/')" k3s sha256sum-amd64.txt

rm -rf seed
mkdir seed
cp "$files"/* "$dir/config.yml" "$dir/k8s-node" seed/
cp "$dir/setup.sh" seed/user-data
mv k3s seed/k3s
echo "instance-id: kubernetes" > seed/meta-data
xorriso -as mkisofs -quiet -V cidata -J -r -o seed.iso seed 2>/dev/null

# The first boot extends the system to the whole disk.
mv resolute-server-cloudimg-amd64.img disk.qcow2
qemu-img resize -q disk.qcow2 20G
timeout 1200 qemu-system-x86_64 -machine q35 -accel kvm -accel tcg -cpu max -smp 2 -m 1536 \
	-display none -serial file:image.log -nic user,model=virtio-net-pci \
	-drive file=disk.qcow2,if=virtio,discard=unmap -drive file=seed.iso,format=raw,if=virtio,readonly=on
grep "PAWAANPU IMAGE READY" image.log

# Only the blocks in use, compressed.
qemu-img convert -c -o compression_type=zstd -O qcow2 disk.qcow2 "$image"
rm -r disk.qcow2 seed seed.iso
qemu-img info "$image"
