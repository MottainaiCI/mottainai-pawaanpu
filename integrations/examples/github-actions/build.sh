#!/bin/sh
# Creates the image of a virtual machine that executes the workflows of GitHub Actions:
# build.sh <directory with the binaries and the services> <image>
set -e
files=$1 image=$2 dir=$(dirname "$0")
node=24.24.0 act=0.2.99
ubuntu=https://cloud-images.ubuntu.com/resolute/current

# get <url of the directory> <file> <file with the checksums>
get() {
	curl -sSfL -o "$2" "$1/$2"
	curl -sSfL "$1/$3" | grep "[ *]$2\$" | sha256sum -c
}
get $ubuntu resolute-server-cloudimg-amd64.img SHA256SUMS
get https://nodejs.org/dist/v$node node-v$node-linux-x64.tar.xz SHASUMS256.txt
get https://github.com/nektos/act/releases/download/v$act act_Linux_x86_64.tar.gz checksums.txt

rm -rf seed
mkdir seed
cp "$files"/* "$dir/config.yml" seed/
cp "$dir/setup.sh" seed/user-data
mv node-v$node-linux-x64.tar.xz seed/node.tar.xz
mv act_Linux_x86_64.tar.gz seed/act.tar.gz
echo "instance-id: github-actions" > seed/meta-data
xorriso -as mkisofs -quiet -V cidata -J -r -o seed.iso seed 2>/dev/null

# The first boot extends the system to the whole disk.
mv resolute-server-cloudimg-amd64.img disk.qcow2
qemu-img resize -q disk.qcow2 30G
timeout 1200 qemu-system-x86_64 -machine q35 -accel kvm -accel tcg -cpu max -smp 2 -m 2048 \
	-display none -serial file:image.log -nic user,model=virtio-net-pci \
	-drive file=disk.qcow2,if=virtio,discard=unmap -drive file=seed.iso,format=raw,if=virtio,readonly=on
grep "PAWAANPU IMAGE READY" image.log

# Only the blocks in use, compressed.
qemu-img convert -c -o compression_type=zstd -O qcow2 disk.qcow2 "$image"
rm -r disk.qcow2 seed seed.iso
qemu-img info "$image"
