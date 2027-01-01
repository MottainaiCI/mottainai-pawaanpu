#!/bin/sh
# As administrator of the cluster: a project of Incus or LXD where a workspace can create only
# unprivileged containers on the network web. Writes on stdout a token for its certificate.
set -e
client=incus
command -v incus > /dev/null || client=lxc
$client project create ci -c features.images=false -c restricted=true \
	-c restricted.networks.access=web -c restricted.containers.nesting=allow \
	-c limits.containers=4 >&2
$client profile device add default root disk path=/ pool=local --project ci >&2
$client profile device add default eth0 nic network=web --project ci >&2
if [ $client = incus ]; then
	incus config trust add pawaanpu-ci --restricted --projects ci -q
else
	lxc config trust add --name pawaanpu-ci --restricted --projects ci -q
fi
