#!/bin/sh
# On your computer: prepare.sh <directory>. Collects what the workspace needs to start the
# containers pawaanpu-1 and pawaanpu-2. The keys of the CA and of the client remain here.
set -e
cd "$(dirname "$0")"
compose=../../../compose top=../../../../..
mkdir "$1"
sh $compose/common/pki.sh alice pawaanpu-1 pawaanpu-2
cp -r $compose/common $compose/lxd-compose job.sh render.yml "$1"
rm "$1/common/pki/ca.key" "$1/common/pki/alice.key"
# Only the certificates of these containers.
for d in "$1"/common/pki/*/; do
	case "$d" in */pawaanpu-[12]/) ;; *) rm -r "$d" ;; esac
done
mkdir -p "$1/programs/contrib"
cp $top/mottainai-pawaanpu $top/pawaanpuctl "$1/programs/"
cp -r $top/contrib/systemd $top/contrib/openrc "$1/programs/contrib/"
