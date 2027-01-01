#!/bin/bash
# A VLAN for the nodes, defined in OVN: vlan.sh create|port <name> <tag> <network>
# create is for one node only, port for each node.
. ./env
action=$1 name=$2 tag=$3 net=$4
mac() { printf '0a:00:00:%02x:%02x:%02x' $((tag / 256)) $((tag % 256)) "$1"; }
case $action in
create)
	# A switch, its exit to the trunk with the tag, and a port for each node.
	ovn-nbctl --may-exist ls-add "$name" \
		-- --may-exist lsp-add "$name" "$name-trunk" \
		-- lsp-set-type "$name-trunk" localnet \
		-- lsp-set-addresses "$name-trunk" unknown \
		-- lsp-set-options "$name-trunk" network_name=vlan \
		-- set logical_switch_port "$name-trunk" tag_request="$tag" tag="$tag"
	for i in 1 2 3; do
		ovn-nbctl --may-exist lsp-add "$name" "$name-$platform-$i" \
			-- lsp-set-addresses "$name-$platform-$i" "$(mac $i) $net.1$i" \
			-- lsp-set-port-security "$name-$platform-$i" "$(mac $i) $net.1$i"
	done
	;;
port)
	# The card of the node. iface-id connects it to its port of the switch.
	ovs-vsctl --may-exist add-port br-int "$name" \
		-- set interface "$name" type=internal mac="\"$(mac "$n")\"" external_ids:iface-id="$name-$platform-$n"
	card "$name" "$net.1$n/24"
	;;
esac
