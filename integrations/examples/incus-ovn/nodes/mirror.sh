#!/bin/bash
# The monitoring ports for the IDS: mirror.sh ports, on each node,
# mirror.sh instances <name>..., on one node only.
. ./env
case $1 in
ports)
	# ids0: what enters and leaves with the external network, VLAN 100 of the trunk.
	ovs-vsctl --may-exist add-port br-vlan ids0 -- set interface ids0 type=internal
	ovs-vsctl -- --id=@ids get port ids0 -- --id=@trunk get port "$trunk" \
		-- --id=@m create mirror name=perimeter select_src_port=@trunk select_dst_port=@trunk \
			select_vlan=100 output_port=@ids \
		-- set bridge br-vlan mirrors=@m >/dev/null
	# ids1: where OVN copies the traffic of the instances that are on this node.
	ovs-vsctl --may-exist add-port br-int ids1 \
		-- set interface ids1 type=internal external_ids:mirror-id=ids
	card ids0
	card ids1
	;;
instances)
	shift
	ovn-nbctl mirror-list | grep -q '^ids:' || ovn-nbctl mirror-add ids local both ids
	for i in "$@"; do
		# The name of the port contains the UUID of the instance.
		port=$(ovn-nbctl --bare --columns=name find logical_switch_port | grep -- "-$($client config get "$i" volatile.uuid)-")
		ovn-nbctl --may-exist lsp-attach-mirror "$port" ids
		echo "$i: $port"
	done
	;;
esac
