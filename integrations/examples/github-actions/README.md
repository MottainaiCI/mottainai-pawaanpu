# GitHub Actions in a virtual machine

An image with Ubuntu 26.04, `mottainai-pawaanpu` and [`act`](https://github.com/nektos/act)
to execute the workflows of a project without a push. The user of the jobs is `runner`, with
`sudo`, as on GitHub: use the image only for disposable machines without other data.

| File | Use |
| --- | --- |
| `build.sh` | Downloads Ubuntu, Node.js and `act`, verifies them and creates the image |
| `setup.sh` | Executed inside of the image at its first boot |
| `config.yml` | Configuration of the daemon in the machines |

```console
$> mkdir files
$> cp mottainai-pawaanpu pawaanpuctl contrib/systemd/mottainai-pawaanpu.service contrib/systemd/pawaanpu-provision.service files/
$> integrations/examples/github-actions/build.sh files github.qcow2
```

With a flavor of `pawaanpu-hostd` that uses the image:

```console
$> vm=$(pawaanpuctl guest create github)
$> pawaanpuctl --guest $vm run --workspace-from . -- sudo act push -P ubuntu-latest=-self-hosted -W .github/workflows/push.yml
$> pawaanpuctl guest destroy $vm
```
