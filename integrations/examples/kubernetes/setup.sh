#!/bin/bash
# Executed by cloud-init at the first boot of the image: it installs the program of
# the cluster, then the machine stops. The cluster starts later, with k8s-node.
# The login prompt would take the console away from this script.
systemctl mask --now serial-getty@ttyS0
exec > /dev/ttyS0 2>&1
set -e
trap 'echo "PAWAANPU IMAGE FAILED"; poweroff' ERR
mkdir -p /run/seed
mount -o ro LABEL=cidata /run/seed
cd /run/seed
modprobe qemu_fw_cfg # It supplies the certificates.
modprobe vxlan       # The network of the pods.

install -m 0755 k3s k8s-node /usr/local/bin/
ln -s k3s /usr/local/bin/kubectl
ln -s k3s /usr/local/bin/crictl
cat > /etc/systemd/system/k3s.service <<'EOF'
[Unit]
Description=Lightweight Kubernetes
After=network-online.target
Wants=network-online.target
[Service]
Type=notify
EnvironmentFile=/etc/default/k3s
ExecStart=/usr/local/bin/k3s $K3S_ROLE
KillMode=process
Delegate=yes
LimitNOFILE=1048576
TasksMax=infinity
TimeoutStartSec=0
Restart=always
RestartSec=5s
[Install]
WantedBy=multi-user.target
EOF

# Pawaanpu, with the certificates supplied at every boot by the host.
install -m 0755 mottainai-pawaanpu pawaanpuctl /usr/bin/
install -m 0644 -t /etc/systemd/system mottainai-pawaanpu.service pawaanpu-provision.service
install -d -m 0755 /etc/mottainai-pawaanpu
install -d -m 0700 /etc/mottainai-pawaanpu/tls
install -m 0600 config.yml /etc/mottainai-pawaanpu/
systemctl enable pawaanpu-provision mottainai-pawaanpu

# The network of the cluster: the card of the machine N has the MAC 52:54:00:77:00:0N.
rm -f /etc/netplan/*.yaml
cat > /etc/systemd/network/10-lan.link <<'EOF'
[Match]
MACAddress=52:54:00:77:00:01 52:54:00:77:00:02 52:54:00:77:00:03
[Link]
Name=lan0
EOF
for n in 1 2 3; do
	printf '[Match]\nMACAddress=52:54:00:77:00:0%s\n[Network]\nAddress=10.77.0.1%s/24\nGateway=10.77.0.1\nDNS=10.77.0.1\nLinkLocalAddressing=no\n' $n $n > /etc/systemd/network/10-lan$n.network
	echo "10.77.0.1$n k8s-$n" >> /etc/hosts
done
systemctl enable systemd-networkd

# The configuration is complete: cloud-init has nothing to do in the machines.
touch /etc/cloud/cloud-init.disabled
systemctl disable ssh.socket ssh.service apt-daily.timer apt-daily-upgrade.timer unattended-upgrades
# These services use memory, and the machines are small.
systemctl mask snapd.service snapd.socket snapd.seeded.service multipathd.service multipathd.socket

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
