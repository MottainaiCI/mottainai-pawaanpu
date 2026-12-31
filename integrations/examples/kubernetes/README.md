# Kubernetes on three virtual machines

Two images for three small machines of `pawaanpu-hostd` on a common network, `10.77.0.0/24`:
Ubuntu 26.04 with [k3s](https://k3s.io), and in `terragon/` Macaroni OS Terragon with kubeadm
and four networks for the pods: a bridge, Cilium, kube-ovn and ovn-kubernetes. The machines
leave through a private network namespace, with NAT, and download the images only through the
proxy of a workspace of `mottainai-pawaanpu`. Use them only for tests: who enters a machine is
`root`.

| File | Use |
| --- | --- |
| `build.sh` | Downloads Ubuntu and k3s, verifies them and creates the image |
| `setup.sh` | Executed inside of the image at its first boot |
| `config.yml` | Configuration of the daemon in the machines |
| `k8s-node` | In the machines: starts the server or an agent of the cluster |
| `k8s-net` | On the host: bridge, network namespace and cards of the machines |
| `k8s-net.nft` | Firewall and NAT of the namespace |
| `images.yml` | Isolation profile with the permitted registries, for the proxy |
| `flavors.yml` | The three machines, for the configuration of `pawaanpu-hostd` |
| `hello.yml` | A service with one copy on each machine |
| `git-deploy` | Applies the manifests of a git repository, from a workspace |
| `policy.yml` | A network policy for that service |
| `terragon/build.sh` | Creates the disk with Macaroni OS Terragon, from the packages of `anise` |
| `terragon/packages` | The packages of the disk |
| `terragon/bootloader.sh` | Optional, after `build.sh`: a second disk that starts by itself with GRUB, with BIOS or UEFI, and with the initrd of `macaronictl` |
| `terragon/packages-bootloader`, `terragon/boot.conf`, `terragon/install-bootloader` | Its packages, its menu, and what the machine executes the first time |
| `terragon/etc/` | The configuration of the nodes, and in `init.d` the services of OpenRC |
| `terragon/kube-ovn/`, `terragon/ovn-kubernetes/` | The permissions in the cluster of these networks |
| `terragon/k8s-node` | In the machines: starts a node with kubeadm and one of the networks |
| `terragon/flavors.yml` | The three machines with Macaroni OS |

The guide is in the [documentation](https://mottainaici.github.io/docs/pawaanpu/use-cases/kubernetes/).
