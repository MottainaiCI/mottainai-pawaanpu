/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package e2e

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/MottainaiCI/mottainai-pawaanpu/tests/testutil"
)

// The generic script of the CI/CD examples.
func TestBuildScript(t *testing.T) {
	r := testutil.Start(t, nil)
	dir := t.TempDir()
	if out, err := exec.Command("go", "build", "-o", filepath.Join(dir, "pawaanpuctl"), "../../cmd/pawaanpuctl").CombinedOutput(); err != nil {
		t.Fatalf("%s: %s", err, out)
	}
	src := filepath.Join(dir, "src")
	testutil.Must(t, os.Mkdir(src, 0755))
	testutil.Must(t, os.WriteFile(filepath.Join(src, "f"), []byte("x"), 0644))
	cert, key := r.Files("ci")
	run := func(command ...string) (string, int) {
		cmd := exec.Command("../../integrations/examples/ci/pawaanpu-build.sh", command...)
		cmd.Env = append(os.Environ(), "PATH="+dir+":"+os.Getenv("PATH"), "PAWAANPU_ENDPOINT=tcp:127.0.0.1", "PAWAANPU_CERT="+cert,
			"PAWAANPU_KEY="+key, "PAWAANPU_CA="+r.CA(), fmt.Sprintf("PAWAANPU_PORTS=%d,%d,%d", r.Ports.Control, r.Ports.Data, r.Ports.Events),
			"BUILD_SOURCES="+src, "BUILD_ARTIFACTS=out", "BUILD_OUTPUT="+filepath.Join(dir, "artifacts"),
			"BUILD_ENV=REF", "REF=a b", "BUILD_SECRETS=TOKEN", `TOKEN=s3 "cr$t`)
		out, _ := cmd.CombinedOutput()
		return string(out), cmd.ProcessState.ExitCode()
	}
	out, code := run("sh", "-c", `test -f f && mkdir out && echo "$REF|$1" > out/r && test "$TOKEN" = 's3 "cr$t' && exit 3`, "x", "two words")
	data, err := os.ReadFile(filepath.Join(dir, "artifacts", "r"))
	if code != 3 || err != nil || string(data) != "a b|two words\n" || strings.Contains(out, "s3 ") {
		t.Errorf("unexpected result %d %q %v: %s", code, data, err, out)
	}
	// Without artifacts a build that succeeded isn't complete.
	if out, code := run("true"); code == 0 {
		t.Errorf("missing artifacts ignored: %s", out)
	}
	l, err := r.Client("ci").Workspaces.List(testutil.Context(t))
	if err != nil || len(l) != 0 {
		t.Errorf("%d workspaces not removed, %v", len(l), err)
	}
}
