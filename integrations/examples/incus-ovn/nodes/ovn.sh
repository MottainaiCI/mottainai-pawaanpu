#!/bin/bash
# Open vSwitch and the databases of OVN. First on the node 1, then on the others.
. ./env
service ovsdb-server
service ovs-vswitchd

# The others enter the cluster that the first one creates.
join=
[ "$n" = 1 ] || join="--db-nb-cluster-remote-addr=$first --db-sb-cluster-remote-addr=$first"
cat > /etc/conf.d/ovn-central <<EOF
OVN_CTL_OPTS="
	--db-nb-addr=$ip --db-nb-create-insecure-remote=yes --db-nb-cluster-local-addr=$ip
	--db-sb-addr=$ip --db-sb-create-insecure-remote=yes --db-sb-cluster-local-addr=$ip
	$join
	--ovn-northd-nb-db=$nb
	--ovn-northd-sb-db=$sb"
EOF
service ovn-central

# How this node finds the databases, and how the others reach it.
ovs-vsctl set open_vswitch . \
	external_ids:ovn-remote="$sb" \
	external_ids:ovn-encap-type=geneve \
	external_ids:ovn-encap-ip="$ip"
service ovn-controller
