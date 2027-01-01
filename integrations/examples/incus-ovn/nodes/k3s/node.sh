#!/bin/bash
# In a container of k3s/create.sh, with the package sys-cluster/k3s or sys-cluster/k3s-bin:
#   node.sh <number> <token> [network of the storage]
# The first is the server, and the others join as agents.
set -e
n=$1 token=$2 storage=${3:-10.20.200} server=10.20.40.11

# The VLANs in the card, with the MAC address of the card.
card() {
	printf '%s\n' "template=interface" "trunk=eth0" "vlan=$1" "ipaddr=\"$2/24\"" > "/etc/conf.d/netif.eth0.$1"
	ln -sf netif.tmpl "/etc/init.d/netif.eth0.$1"
	rc-update add "netif.eth0.$1" default >/dev/null 2>&1
	rc-service "netif.eth0.$1" --ifstopped start </dev/null
}
card 10 "10.20.41.1$n"
card 20 "$storage.3$n"

mkdir -p /etc/rancher/k3s
service=k3s-agent
[ "$n" != 1 ] || service=k3s
cat > /etc/rancher/k3s/config.yaml <<EOF
# The nodes talk on eth0, the pods on the VLAN 10: the nodes of a VLAN see each other, so
# flannel needs only routes, without another tunnel in that of OVN.
node-ip: 10.20.40.1$n
flannel-iface: eth0.10
# An unprivileged container can't write these values of the kernel.
kubelet-arg:
  - feature-gates=KubeletInUserNamespace=true
kube-proxy-arg:
  - conntrack-max-per-core=0
  - conntrack-tcp-timeout-established=0
  - conntrack-tcp-timeout-close-wait=0
EOF
if [ $service = k3s ]; then
	cat >> /etc/rancher/k3s/config.yaml <<-EOF
	flannel-backend: host-gw
	# The load balancer is that of OVN.
	disable: [traefik, servicelb, metrics-server]
	EOF
	echo "K3S_TOKEN=$token" > /etc/rancher/k3s/$service.env
else
	printf '%s\n' "K3S_URL=https://$server:6443" "K3S_TOKEN=$token" > /etc/rancher/k3s/$service.env
fi
chmod 600 /etc/rancher/k3s/$service.env
# The limits that an unprivileged container can have.
echo 'K3S_ULIMIT="-n 65536"' > /etc/conf.d/$service
rc-update add $service default >/dev/null 2>&1
rc-service $service restart </dev/null
