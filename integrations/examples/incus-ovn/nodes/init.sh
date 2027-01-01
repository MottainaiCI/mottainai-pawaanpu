#!/bin/bash
# The cluster of Incus or LXD, after bridges.sh:
#   init.sh create                 on the first node
#   init.sh token <name>...        on the first node: the names of the others with their token
#   init.sh join [token]           on the others, one at a time; without it, from $tokens
#   init.sh uplink                 on one node: the databases of OVN and the external network
#   init.sh wait <network>...      until they are ready: LXD creates them in background
# A node that is already in the cluster isn't modified.
. ./env
clustered() { $client cluster list -f csv >/dev/null 2>&1; }
name=$(uname -n)
case $1 in
create)
	clustered && exit 0
	$init --preseed <<-EOF
	config: {core.https_address: "$ip:8443"}
	storage_pools:
	- {name: ${pool:-local}, driver: dir}
	profiles:
	- name: default
	  devices:
	    root: {type: disk, path: /, pool: ${pool:-local}}
	cluster: {server_name: $name, enabled: true}
	EOF
	;;
token)
	shift
	for m; do
		$client cluster list -f csv | grep -q "^$m," && continue
		# A token is valid once: one that was never used is replaced.
		$client cluster revoke-token "$m" >/dev/null 2>&1 || true
		echo "$m $($client cluster add "$m" -q | tail -1)"
	done
	;;
join)
	clustered && exit 0
	token=${2:-$(echo "$tokens" | sed -n "s/^$name //p")}
	[ -n "$token" ] || { echo "$name: the token is missing" >&2; exit 1; }
	$init --preseed <<-EOF
	cluster: {enabled: true, server_address: "$ip:8443", cluster_token: $token}
	EOF
	;;
uplink)
	$client config set network.ovn.northbound_connection="$nb"
	$client network list -f csv | grep -q '^UPLINK,' && exit 0
	for m in $($client cluster list -f csv | cut -d, -f1); do
		$client network create UPLINK --type=physical parent=br-ext --target="$m"
	done
	$client network create UPLINK --type=physical ipv4.gateway="${uplink_gateway:-192.0.2.1/24}" \
		ipv4.ovn.ranges="${uplink_ranges:-192.0.2.10-192.0.2.19}" \
		ipv4.routes="${uplink_routes:-192.0.2.64/26,198.51.100.0/24}" \
		dns.nameservers="${uplink_dns:-192.0.2.1}"
	;;
wait)
	shift
	for net; do
		for i in $(seq 60); do
			$client network show "$net" 2>/dev/null | grep -qi '^status: created' && continue 2
			sleep 1
		done
		echo "the network $net isn't ready" >&2
		exit 1
	done
	;;
*) sed -n '2,8p' "$0"; exit 2 ;;
esac
