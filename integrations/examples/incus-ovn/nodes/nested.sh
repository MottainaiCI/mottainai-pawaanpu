#!/bin/bash
# VLANs inside the instances: a card of an instance carries other networks of OVN, each one
# with its tag, as a trunk:
#   nested.sh network <name>                        a network of OVN only for the VLANs
#   nested.sh port <network> <vlan> <instance> <address/mask>
# On one node only. <network> can also be a VLAN of vlan.sh: OVN translates the tag of the
# instance in that of the physical network.
. ./env
action=$1
shift
case $action in
network)
	# Without a router: who is on this network sees only the others that are on it.
	ovn-nbctl --may-exist ls-add "$1"
	;;
port)
	network=$1 vlan=$2 instance=$3 address=${4%/*}
	# The port of the card eth0: the name contains the UUID of the instance.
	# The VLAN in the instance has the MAC address of its card.
	card=$($client config get "$instance" volatile.eth0.hwaddr)
	uuid=$($client config get "$instance" volatile.uuid)
	parent=$(ovn-nbctl --bare --columns=name find logical_switch_port | grep -- "-$uuid-eth0$")
	[ -n "$parent" ] || { echo "$instance isn't on a network of OVN" >&2; exit 1; }
	# Again from the beginning: an instance that was created again has another port.
	ovn-nbctl --if-exists lsp-del "$network-$instance"
	ovn-nbctl lsp-add "$network" "$network-$instance" "$parent" "$vlan" \
		-- lsp-set-addresses "$network-$instance" "$card $address"
	echo "$instance: eth0.$vlan, $4"
	;;
esac
