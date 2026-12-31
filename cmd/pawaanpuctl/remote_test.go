/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

const catalog = `{"products":{
"alpine:amd64":{"aliases":"alpine/vm","arch":"amd64","os":"Alpine","release":"3.22","versions":{
 "20261230_13:00":{"items":{"a":{"ftype":"incus.tar.xz","path":"m"},"b":{"ftype":"disk-kvm.img","path":"new.qcow2","sha256":"SUM","size":2097152}}},
 "20261229_13:00":{"items":{"b":{"ftype":"disk-kvm.img","path":"old.qcow2","sha256":"SUM","size":1}}}}},
"alpine:arm64":{"aliases":"alpine/vm","arch":"arm64","os":"Alpine","release":"3.22","versions":{"20261230":{"items":{"b":{"ftype":"disk-kvm.img","path":"arm.qcow2","sha256":"SUM","size":1}}}}},
"other:amd64":{"aliases":"same","arch":"amd64","os":"Other","release":"1","versions":{"20261230":{"items":{"b":{"ftype":"disk1.img","path":"o1","sha256":"SUM","size":1}}}}},
"other2:amd64":{"aliases":"same","arch":"amd64","os":"Other","release":"2","versions":{"20261230":{"items":{"b":{"ftype":"disk1.img","path":"o2","sha256":"SUM","size":1}}}}}}}`

func TestRemotes(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	sum := strings.Repeat("ab", 32)
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "index.json") {
			io.WriteString(w, `{"index":{"images":{"datatype":"image-downloads","path":"streams/v1/images.json","products":["x"]}}}`)
			return
		}
		io.WriteString(w, strings.ReplaceAll(catalog, "SUM", sum))
	}))
	defer s.Close()
	output := func(args ...string) (string, error) {
		t.Helper()
		f, err := os.Create(filepath.Join(t.TempDir(), "out"))
		if err != nil {
			t.Fatal(err)
		}
		old := os.Stdout
		os.Stdout = f
		err = ctl(args...)
		os.Stdout = old
		f.Close()
		b, _ := os.ReadFile(f.Name())
		return string(b), err
	}

	for name, args := range map[string][]string{
		"name": {"a:b", s.URL}, "http": {"a", "http://example.org"}, "url": {"a", "example.org"}, "existing": {"images", s.URL},
		"protocol": {"a", s.URL, "--protocol", "incus"},
	} {
		if _, err := output(append([]string{"remote", "add"}, args...)...); err == nil {
			t.Errorf("%s: error expected", name)
		}
	}
	if _, err := output("remote", "add", "local", s.URL+"/"); err != nil {
		t.Fatal(err)
	}
	if _, err := output("remote", "remove", "images"); err == nil {
		t.Error("a default remote can't be removed")
	}
	if out, err := output("remote", "list"); err != nil || !strings.Contains(out, "local") || !strings.Contains(out, "ubuntu") {
		t.Errorf("%v %s", err, out)
	}
	if out, err := output("image", "list", "local:ALPINE", "--arch", "amd64"); err != nil || strings.Count(out, "\n") != 2 || !strings.Contains(out, "20261230_13:00  2 MiB") {
		t.Errorf("%v %s", err, out)
	}
	if out, err := output("image", "list", "local:", "--arch", "all", "--version", "all"); err != nil || strings.Count(out, "\n") != 6 {
		t.Errorf("%v %s", err, out)
	}
	if out, err := output("image", "show", "local:alpine/vm", "--arch", "amd64", "--version", "20261229_13:00"); err != nil || !strings.Contains(out, s.URL+"/old.qcow2") {
		t.Errorf("%v %s", err, out)
	}
	for _, ref := range []string{"local:same", "local:missing", "none:x", "x"} {
		if _, err := output("image", "show", ref, "--arch", "amd64"); err == nil {
			t.Errorf("%s: error expected", ref)
		}
	}
	out, err := output("image", "flavor", "local:alpine/vm", "--arch", "amd64", "--name", "small", "--version", "")
	f := flavorFile{}
	if err != nil || yaml.Unmarshal([]byte(out), &f) != nil || f.Flavors["small"] == nil {
		t.Fatalf("%v %s", err, out)
	}
	q := f.Flavors["small"].QEMU
	if err := q.Validate(); err != nil || q.Image.URL != s.URL+"/new.qcow2" || q.Image.SHA256 != sum || q.Firmware == "" || q.Setup == nil {
		t.Errorf("%v %s", err, out)
	}
	if _, err := output("remote", "remove", "local"); err != nil {
		t.Error(err)
	}
	if _, err := output("image", "list", "local:"); err == nil {
		t.Error("the remote must be removed")
	}
}
