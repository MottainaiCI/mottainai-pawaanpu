#!/bin/bash
# A cluster of k3s in three containers, one for each node of Incus. On one node, after the
# network and the profile "k3s": k3s/create.sh [image]
# The card eth0 is on the network k3s. In the same card there are two VLANs:
#   10  the network "pods" of OVN, only for the traffic between the pods
#   20  the network "storage" of vlan.sh, that on the trunk is the VLAN 200
cd "$(dirname "$0")/.." && . ./env
image=${1:-macaroni:macaroni/terragon-minimal}
storage=${K3S_STORAGE_NET:-10.20.200} # The network of vlan.sh create storage.
mapfile -t members < <($client cluster list -f csv | cut -d, -f1)
./nested.sh network pods
for i in 1 2 3; do
	$client info "k3s-$i" >/dev/null 2>&1 || $client launch "$image" "k3s-$i" --profile k3s \
		--target "${members[$((i - 1))]}" --device eth0,ipv4.address="10.20.40.1$i" </dev/null
	./nested.sh port pods 10 "k3s-$i" "10.20.41.1$i/24"
	./nested.sh port storage 20 "k3s-$i" "$storage.3$i/24"
	$client file push -p k3s/node.sh "k3s-$i/root/node.sh"
done
