#!/bin/sh
# Creates a second disk, that starts by itself with GRUB, with BIOS and with UEFI:
# bootloader.sh <output directory>
# Execute it as root after build.sh, with the same directory. It needs QEMU with KVM.
#
# The initrd and the menu are created by macaronictl in a machine started one time with
# the kernel outside of the disk: it sees the same devices of the nodes.
set -e
out=$(cd "$1" && pwd) dir=$(cd "$(dirname "$0")" && pwd)
root=$out/root disk=$out/grub.raw
size=12288 start=66 # MiB, of the disk and before the system.
anise --config "$out/anise.yml" install -y --skip-finalizers $(grep -v '^#' "$dir/packages-bootloader")
anise --config "$out/anise.yml" cleanup
cp "$dir/boot.conf" "$root/etc/boot.conf"
cp "$root/etc/fstab" "$out/fstab.direct"
restore() {
	mv "$out/fstab.direct" "$root/etc/fstab"
	[ ! -e "$root/sbin/init.system" ] || mv "$root/sbin/init.system" "$root/sbin/init"
	rm -f "$disk"
}
trap restore EXIT
# The ready initramfs always starts /sbin/init. The disk puts back its own in the first start.
mv "$root/sbin/init" "$root/sbin/init.system"
install -m 0755 "$dir/install-bootloader" "$root/sbin/init"
# The disk now has partitions. The label doesn't depend on their number.
sed -i 's|^/dev/vda[[:space:]]|LABEL=terragon |' "$root/etc/fstab"
echo 'LABEL=EFI /boot/efi vfat noauto,noatime,umask=0077 0 0' >> "$root/etc/fstab"

# 1 MiB for the code of GRUB with BIOS, 64 for the EFI partition, the rest for the system.
rm -f "$disk"
truncate -s ${size}M "$disk"
sfdisk -q "$disk" <<EOF
label: gpt
start=1MiB, size=1MiB, type=21686148-6449-6E6F-744E-656564454649
start=2MiB, size=$((start - 2))MiB, type=U
start=${start}MiB, type=L
EOF
mkfs.ext4 -q -L terragon -d "$root" -E offset=$((start * 1024 * 1024)) "$disk" $((size - start - 1))M

timeout 300 qemu-system-x86_64 -enable-kvm -cpu host -m 1024 -smp 2 -nographic -nic none -no-reboot \
	-drive "file=$disk,format=raw,if=virtio,cache=unsafe" -kernel "$out/kernel" -initrd "$out/initramfs" \
	-append "root=/dev/vda3 rootfstype=ext4 earlyprintk=serial,ttyS0,115200 console=ttyS0 panic=1" \
	< /dev/null | tee "$out/bootloader.log"
grep -q 'install-bootloader: done' "$out/bootloader.log"
e2fsck -fp "$disk?offset=$((start * 1024 * 1024))"
qemu-img convert -c -o compression_type=zstd -O qcow2 "$disk" "$out/terragon-grub.qcow2"
qemu-img info "$out/terragon-grub.qcow2"
