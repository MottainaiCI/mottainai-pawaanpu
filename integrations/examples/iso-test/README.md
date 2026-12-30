# Test of the ISO images

`iso-test` starts an ISO, or the disk installed from it, with QEMU and follows a list of
steps: it waits for texts on the serial console, sends commands, presses keys and saves
screenshots. The ISO isn't modified. It needs Python 3.8 or later, QEMU 7.1 or later and,
with `--uefi`, the OVMF firmware. With `/dev/kvm` it uses KVM, otherwise the slower emulation.

| Directory | Test |
| --- | --- |
| `alpine` | Alpine virt: BIOS, UEFI, installation and start of the installed system |
| `macaroni` | Live of Macaroni OS with Xfce: BIOS and UEFI, until the desktop |
| `rhel` | Automatic installation of RHEL 9 from the DVD: creates a qcow2 image with `mottainai-pawaanpu` |
| `ubuntu` | The same with the ISO of Ubuntu Server 24.04 and its autoinstall |

Execute them in a workspace of a node:

```console
$> ws=$(pawaanpuctl workspace create iso)
$> pawaanpuctl upload $ws . .
$> pawaanpuctl upload $ws ~/iso .
$> pawaanpuctl run $ws -- sh alpine/test.sh alpine-virt-3.24.4-x86_64.iso
$> pawaanpuctl fetch $ws results ./results
```

`iso-test --help` and the beginning of the file describe the options and the steps.
