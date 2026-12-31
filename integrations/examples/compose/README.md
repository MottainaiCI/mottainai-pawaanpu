# Install Pawaanpu with lxd-compose and ssh-compose

Two projects that install `mottainai-pawaanpu` and leave it ready for a client with a certificate:

| Directory | Tool | Installs on |
| --- | --- | --- |
| `lxd-compose` | [lxd-compose](https://github.com/MottainaiCI/lxd-compose) | New Incus or LXD containers |
| `ssh-compose` | [ssh-compose](https://github.com/MottainaiCI/ssh-compose) | Hosts that accept SSH |
| `common` | | What both use: the certificates, the configuration and the installation script |

They work with systemd and OpenRC. The guide, with the output, is on the site: *Install nodes with lxd-compose or ssh-compose*.

```console
$> make build                                  # in the root of this repository
$> export PATH=$PWD:$PATH                      # for pawaanpuctl
$> cd integrations/examples/compose/lxd-compose   # or ssh-compose
$> $EDITOR render/default.yml                  # the nodes; for SSH also remotes/config.yml
$> lxd-compose apply pawaanpu                  # or ssh-compose apply pawaanpu
```

The first run creates a CA and the certificates in `common/pki`. Keep that directory: `ca.key` can create clients of all your nodes. Git ignores it.

Run the same command again to update the programs or the configuration, `common/config.yml.tmpl`. It restarts the daemon, that ends the commands in progress.
