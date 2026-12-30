# Networks of the workspaces

Example of the network namespaces used by the profiles with `network: "netns:<name>"`, with
NAT and filters. Modify the addresses, then:

```console
$> sudo install -m 0755 pawaanpu-net /usr/local/sbin/
$> sudo install -m 0644 pawaanpu-net.nft /etc/
```

The daemon can execute it, with these lines in `/etc/mottainai-pawaanpu/config.yml`:

```yaml
hooks:
  start:
    - path: /usr/local/sbin/pawaanpu-net
  stop:
    - path: /usr/local/sbin/pawaanpu-net
```

`pawaanpu-net.service` (systemd) and `pawaanpu-net.initd` (OpenRC) are the alternative
without the hooks, i.e. if the networks are used also by other programs.

## Scenarios

`pawaanpu-net` and `pawaanpu-net.nft` of this directory create two networks, `ai` and `build`.
Each subdirectory is instead a complete and independent set: configuration of the daemon,
script and rules.

| Directory | Content |
| --- | --- |
| `1-internet` | Internet through the masquerade, internal network refused |
| `2-registry` | Only an internal registry, with a reserved address (snat) |
| `3-shared` | Two networks, workspaces that share the first one |
| `4-publish` | A port of the node leads to the service of a workspace (dnat) |
| `5-wireguard` | Only a WireGuard tunnel, with the files of the VPN server |
| `6-vrf` | Two customers with the same addresses, each one with its VRF and its VLAN |

They need `/etc/netns/<name>/resolv.conf` too. The guide "Give the workspaces a network with
NAT" of the documentation describes them step by step.
