# Incus or LXD with OVN on three virtual machines

Three persistent machines of `pawaanpu-hostd` with Macaroni OS Terragon: a cluster of Incus or
LXD, with its networks in OVN on Open vSwitch. The router of the external network is a
network namespace of the host, also connected to the host itself. Use them only for tests: who
enters a machine is `root`, and the databases of OVN have no TLS.

| File | Use |
| --- | --- |
| `build.sh` | Creates the disk with Macaroni OS Terragon, from the packages of `anise`: `PLATFORM=incus`, the default, or `lxd` |
| `packages` | The packages of the disk |
| `etc/` | The configuration of the nodes, and in `init.d` the service for the power button |
| `config.yml` | Configuration of the daemon in the machines, with the isolation profiles `build` and `incus` |
| `flavors.yml` | The three machines, for the configuration of `pawaanpu-hostd` |
| `incus-net`, `incus-net.nft` | On the host: bridges, cards of the machines, and the namespace with firewall and NAT |
| `bird.conf` | BGP on the router, with BIRD |
| `ovn-node` | In the machines: `ovn-node check` verifies services, databases and members |
| `nodes/ovn.sh` | Starts Open vSwitch and the databases of OVN, on each node |
| `nodes/bridges.sh` | The bridges for the VLANs and for the external network, then Incus or LXD |
| `nodes/init.sh` | The cluster of Incus or LXD: the first node, the tokens, the others, the external network |
| `nodes/ui.sh` | The web interface of Incus, before the cluster |
| `nodes/vlan.sh` | A VLAN between the nodes, defined in OVN |
| `nodes/vlan-router.sh` | A router of OVN between two VLANs, and the DHCP for the containers on them |
| `nodes/nested.sh` | VLANs inside the card of an instance, each one on its network of OVN |
| `nodes/k3s/` | k3s in three containers, with nested VLANs |
| `nodes/mirror.sh` | The monitoring ports of Open vSwitch and OVN |
| `nodes/ids/` | Configuration and rules of Suricata |
| `dns/` | The zones of Incus in BIND: configuration and keys |
| `compose/ssh-compose/` | The cluster and Pawaanpu on its nodes, from your computer |
| `compose/lxd-compose/` | Networks, profiles and test containers, from a node |
| `compose/workspace/` | A service started by `lxd-compose` from an isolated workspace |

The guide is in the [documentation](https://mottainaici.github.io/docs/pawaanpu/use-cases/incus-ovn/).
