#!/bin/bash
# The bridge of the VLANs and that of the external network, on all the nodes.
. ./env
card "$trunk"
ovs-vsctl --may-exist add-br br-vlan -- --may-exist add-port br-vlan "$trunk"
# br-ext is the VLAN 100 without the tag: two patch ports connect it to the trunk.
ovs-vsctl --may-exist add-br br-ext \
	-- --may-exist add-port br-vlan vlan100-ext tag=100 \
	-- set interface vlan100-ext type=patch options:peer=ext-vlan100 \
	-- --may-exist add-port br-ext ext-vlan100 \
	-- set interface ext-vlan100 type=patch options:peer=vlan100-ext
# The name that OVN uses for the trunk.
ovs-vsctl set open_vswitch . external_ids:ovn-bridge-mappings=vlan:br-vlan
service lxcfs
service $platform
