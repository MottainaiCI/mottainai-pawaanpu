#!/bin/sh
# All the tests of an Alpine virt ISO: test.sh <iso>
# Every test runs also if the previous one failed.
iso=$1 dir=$(dirname "$0") failed=0

check() {
	name=$1; shift
	echo "== $name"
	python3 "$dir/../iso-test" --out "results/$name" "$@" || failed=1
}

sha256sum -c "$iso.sha256" || exit 1
check bios --iso "$iso" --steps "$dir/bios.steps"
check uefi --iso "$iso" --steps "$dir/uefi.steps" --uefi
check install --iso "$iso" --steps "$dir/install.steps" --disk disk.qcow2 --network
check installed --steps "$dir/installed.steps" --disk disk.qcow2
exit $failed
