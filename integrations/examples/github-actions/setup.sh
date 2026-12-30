#!/bin/bash
# Executed by cloud-init at the first boot of the image: it installs what the jobs
# need, then the machine stops.
# The login prompt would take the console away from this script.
systemctl mask --now serial-getty@ttyS0
exec > /dev/ttyS0 2>&1
set -e
trap 'echo "PAWAANPU IMAGE FAILED"; poweroff' ERR
mkdir -p /run/seed
mount -o ro LABEL=cidata /run/seed
cd /run/seed

# The tools of the jobs. The image of GitHub has many more: add here yours.
export DEBIAN_FRONTEND=noninteractive
apt-get update -q
apt-get install -qy build-essential git curl jq unzip zip
# qemu_fw_cfg supplies the certificates. In Ubuntu 24.04 it's in another package.
modprobe qemu_fw_cfg || {
	apt-get install -qy linux-modules-extra-$(uname -r)
	modprobe qemu_fw_cfg
}
apt-get clean
tar -xJf node.tar.xz -C /usr/local --strip-components 1 --no-same-owner --exclude='*.md' --exclude=LICENSE
tar -xzf act.tar.gz -C /usr/local/bin --no-same-owner act

# As on GitHub: the user of the jobs can use sudo without a password.
useradd --create-home --shell /bin/bash --uid 1001 runner
echo 'runner ALL=(ALL) NOPASSWD:ALL' > /etc/sudoers.d/runner
chmod 440 /etc/sudoers.d/runner
# The first start of act asks for the image to use, without this file.
install -d -o runner -g runner /home/runner/.config /home/runner/.config/act
echo '-P ubuntu-latest=-self-hosted' > /home/runner/.config/act/actrc
echo '-P ubuntu-26.04=-self-hosted' >> /home/runner/.config/act/actrc

# Pawaanpu, with the certificates supplied at every boot by the host.
install -m 0755 mottainai-pawaanpu pawaanpuctl /usr/bin/
install -m 0644 -t /etc/systemd/system mottainai-pawaanpu.service pawaanpu-provision.service
install -d -m 0755 /etc/mottainai-pawaanpu
install -d -m 0700 /etc/mottainai-pawaanpu/tls
install -m 0600 config.yml /etc/mottainai-pawaanpu/
systemctl enable pawaanpu-provision mottainai-pawaanpu

# The configuration is complete: cloud-init has nothing to do in the machines, and
# the automatic updates would disturb the jobs.
touch /etc/cloud/cloud-init.disabled
systemctl disable ssh.socket ssh.service apt-daily.timer apt-daily-upgrade.timer unattended-upgrades
echo github > /etc/hostname
sed -i 's/^127.0.0.1 .*/127.0.0.1 localhost github/' /etc/hosts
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

# The machines of pawaanpu-hostd have no video card.
cat > /etc/default/grub.d/90-pawaanpu.cfg <<'EOF'
GRUB_TIMEOUT=1
GRUB_TERMINAL=console
GRUB_GFXPAYLOAD_LINUX=text
GRUB_CMDLINE_LINUX="console=tty0 console=ttyS0,115200"
EOF
update-grub

# Every machine created from the image gets its own.
truncate -s 0 /etc/machine-id
rm -f /etc/ssh/ssh_host_*
echo "PAWAANPU IMAGE READY"
poweroff
