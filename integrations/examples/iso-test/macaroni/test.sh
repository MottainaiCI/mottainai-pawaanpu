#!/bin/sh
# Test of a live ISO of Macaroni OS, with BIOS and UEFI at the same time:
# test.sh <iso>. It needs 8 GiB of free memory.
iso=$1 dir=$(dirname "$0")

check() {
	name=$1; shift
	python3 "$dir/../iso-test" --out "results/$name" --iso "$iso" --memory 4096 "$@" --steps "$dir/live.steps" > "results/$name.txt" 2>&1
}

sha256sum -c "$iso.sha256" || exit 1
mkdir -p results
check bios --steps "$dir/bios.steps" & bios=$!
check uefi --steps "$dir/uefi.steps" --uefi & uefi=$!
failed=0
wait $bios || failed=1
wait $uefi || failed=1
for name in bios uefi; do
	echo "== $name"
	cat "results/$name.txt"
done
exit $failed
