#!/bin/bash
# A router of OVN between VLANs, and the addresses for the instances that are on them:
#   vlan-router.sh router <vlan> <gateway> <vlan> <gateway>...
#   vlan-router.sh dhcp <vlan> <gateway> <instance> <address>
# On one node only. The VLANs must exist: vlan.sh create.
. ./env
# The nodes that can execute the router: the first that is available is active.
group=$(ovn-nbctl --bare --columns=_uuid find ha_chassis_group name=vlans)
if [ -z "$group" ]; then
	ovn-nbctl ha-chassis-group-add vlans
	priority=30
	for c in $(ovn-sbctl --bare --columns=name list chassis); do
		ovn-nbctl ha-chassis-group-add-chassis vlans "$c" $priority
		priority=$((priority - 10))
	done
	group=$(ovn-nbctl --bare --columns=_uuid find ha_chassis_group name=vlans)
fi
# The MAC address of a gateway, from its IPv4 address.
mac() { printf '0a:01:%02x:%02x:%02x:%02x' $(echo "$1" | tr . ' '); }

action=$1
shift
case $action in
router)
	ovn-nbctl --may-exist lr-add vlans
	while [ $# -ge 2 ]; do
		# A port of the router, connected to a port of the switch.
		ovn-nbctl --may-exist lrp-add vlans "vlans-$1" "$(mac "$2")" "$2/24" \
			-- set logical_router_port "vlans-$1" ha_chassis_group="$group" \
			-- --may-exist lsp-add "$1" "$1-router" \
			-- lsp-set-type "$1-router" router \
			-- lsp-set-addresses "$1-router" router \
			-- lsp-set-options "$1-router" router-port="vlans-$1"
		shift 2
	done
	;;
dhcp)
	vlan=$1 gateway=$2 instance=$3 address=$4
	options=$(ovn-nbctl --bare --columns=_uuid find dhcp_options cidr="${gateway%.*}.0/24" external_ids:vlan="$vlan")
	if [ -z "$options" ]; then
		options=$(ovn-nbctl create dhcp_options cidr="${gateway%.*}.0/24" external_ids:vlan="$vlan")
		ovn-nbctl dhcp-options-set-options "$options" lease_time=3600 \
			router="$gateway" server_id="$gateway" server_mac="$(mac "$gateway")"
	fi
	# external: the instance isn't connected to OVN, it's reached with the VLAN.
	card=$($client config get "$instance" volatile.eth0.hwaddr)
	ovn-nbctl --may-exist lsp-add "$vlan" "$vlan-$instance" \
		-- lsp-set-type "$vlan-$instance" external \
		-- lsp-set-addresses "$vlan-$instance" "$card $address" \
		-- lsp-set-dhcpv4-options "$vlan-$instance" "$options" \
		-- set logical_switch_port "$vlan-$instance" ha_chassis_group="$group"
	;;
esac
