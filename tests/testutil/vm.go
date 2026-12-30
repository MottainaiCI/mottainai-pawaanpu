/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package testutil

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// fakeQEMU is executed in place of QEMU: the daemon is a process of the host
// that receives the certificates and the ports as a virtual machine.
const fakeQEMU = `#!/bin/bash
set -e
printf '%%s\n' "$@" > %[1]s/args
d=$(mktemp -d %[1]s/guest.XXXXXX); chmod 755 $d; echo $$ >> %[1]s/pids
while [ $# -gt 0 ]; do
  case "$1" in
  -fw_cfg) n=${2#name=opt/org.mottainai.pawaanpu/}; f=${n#*,file=}; n=${n%%%%,*}
    mkdir -p $d/fw/$n; cp "$f" $d/fw/$n/raw;;
  -name) name=$2;;
  -netdev) ports=$(grep -o '127.0.0.1:[0-9]*' <<< "$2" | cut -d: -f2);;
  esac
  shift
done
set -- $ports
[ ! -e %[1]s/before ] || . %[1]s/before
%[1]s/daemon provision --source $d/fw --tls-dir $d/tls
cat > $d/daemon.yml <<EOF
agent: {state_dir: $d/state, runtime_dir: $d/run}
transports:
  vsock: {enabled: false}
  unix: {enabled: false}
  tcp: {enabled: true, bind_address: 127.0.0.1, ports: {control: $1, data: $2, events: $3}}
tls_profiles:
  default-mtls: {cert: $d/tls/server.crt, key: $d/tls/server.key, client_ca: $d/tls/ca.crt}
execution: {user: "%[2]s", grace_period: 1s}
EOF
# The monitor of a persistent machine. The file off-<name> is a shutdown asked by
# its system.
if { true >&3; } 2>/dev/null; then
  pid=$$
  (off() { echo '{"event":"SHUTDOWN","data":{"guest":true}}' >&3; kill -TERM $pid; exit; }
  while true; do
    rc=0; read -r -t 0.1 l <&3 || rc=$?
    [ ! -e "%[1]s/off-$name" ] || { rm "%[1]s/off-$name"; off; }
    [ $rc -le 128 ] || continue
    [ $rc -eq 0 ] || exit 0
    case "$l" in *system_powerdown*) [ -e %[1]s/ignore ] || off;; esac
  done) &
  exec 3>&-
fi
exec %[1]s/daemon daemon -c $d/daemon.yml
`

// FakeQEMU creates a directory with a program qemu that executes the daemon in
// place of a virtual machine, and with a disk base.img. The file before, if it
// exists, is executed before the daemon.
func FakeQEMU(t testing.TB) string {
	t.Helper()
	if _, err := exec.LookPath("qemu-img"); err != nil {
		t.Skip(err)
	}
	dir, err := os.MkdirTemp("", "pwn")
	Must(t, err)
	t.Cleanup(func() { os.RemoveAll(dir) })
	Must(t, os.Chmod(dir, 0755))
	out, err := exec.Command("go", "build", "-o", filepath.Join(dir, "daemon"),
		"github.com/MottainaiCI/mottainai-pawaanpu/cmd/mottainai-pawaanpu").CombinedOutput()
	if err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	user := fmt.Sprintf("%d:%d", os.Getuid(), os.Getgid())
	if os.Getuid() == 0 {
		user = "65534:65534"
	}
	Must(t, os.WriteFile(filepath.Join(dir, "qemu"), []byte(fmt.Sprintf(fakeQEMU, dir, user)), 0755))
	Must(t, os.WriteFile(filepath.Join(dir, "base.img"), make([]byte, 1<<20), 0644))
	return dir
}

// Machines returns how many fake machines were started. It fails if one is
// still running.
func Machines(t testing.TB, dir string) int {
	t.Helper()
	data, _ := os.ReadFile(filepath.Join(dir, "pids"))
	pids := strings.Fields(string(data))
	for _, p := range pids {
		if _, err := os.Stat("/proc/" + p); err == nil {
			t.Errorf("machine %s not terminated", p)
		}
	}
	return len(pids)
}
