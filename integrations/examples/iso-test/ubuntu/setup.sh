#!/bin/sh
# Executed by the installer inside of the new system.
set -e
useradd --system --shell /usr/sbin/nologin mottainai-pawaanpu
systemctl enable pawaanpu-provision mottainai-pawaanpu
echo ubuntu2404 > /etc/hostname

# The configuration is complete: cloud-init has nothing to do in the machines.
touch /etc/cloud/cloud-init.disabled

# DHCP on any network card. Without one the boot doesn't wait.
rm -f /etc/netplan/*.yaml
cat > /etc/netplan/01-dhcp.yaml <<'EOF'
network:
  version: 2
  ethernets:
    all:
      match: {name: "e*"}
      dhcp4: true
      optional: true
EOF
chmod 600 /etc/netplan/01-dhcp.yaml

# The machines of pawaanpu-hostd have no video card: with the graphical menu,
# that is the default, GRUB would stop them.
mkdir -p /etc/default/grub.d
cat > /etc/default/grub.d/90-pawaanpu.cfg <<'EOF'
GRUB_TIMEOUT=1
GRUB_TERMINAL=console
GRUB_GFXPAYLOAD_LINUX=text
GRUB_CMDLINE_LINUX="console=tty0 console=ttyS0,115200"
EOF
update-grub

# Every machine created from the image gets its own.
truncate -s 0 /etc/machine-id
