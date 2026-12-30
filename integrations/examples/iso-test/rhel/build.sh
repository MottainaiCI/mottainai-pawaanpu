#!/bin/sh
# Creates the image of a virtual machine with RHEL 9 and mottainai-pawaanpu:
# build.sh <iso> <directory with the binaries and the services> <image>
set -e
iso=$1 files=$2 image=$3 dir=$(dirname "$0")

# The disk of the answers: Anaconda looks for its label.
rm -rf seed
mkdir seed
cp "$files"/* "$dir/ks.cfg" "$dir/config.yml" seed/
xorriso -as mkisofs -quiet -V OEMDRV -J -r -o seed.iso seed 2>/dev/null

rm -f disk.qcow2
python3 "$dir/../iso-test" --out results --iso "$iso" --data seed.iso --disk disk.qcow2 --disk-size 10G \
	--memory 4096 --timeout 1200 --steps "$dir/install.steps"

# Only the blocks in use, compressed.
qemu-img convert -c -O qcow2 disk.qcow2 "$image"
rm disk.qcow2
qemu-img info "$image"
