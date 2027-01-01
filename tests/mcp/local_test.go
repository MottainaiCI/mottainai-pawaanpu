/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package mcp

import (
	"crypto/sha256"
	"encoding/hex"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/MottainaiCI/mottainai-pawaanpu/internal/config"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/integration"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/mcp"
	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/integration/identity"
	. "github.com/MottainaiCI/mottainai-pawaanpu/tests/testutil"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"
)

// A request in progress ends with the credentials of the user.
func TestExpiration(t *testing.T) {
	ca, key := Delegation(t)
	rt := Start(t, func(c *config.Config) { c.TLSProfiles["default-mtls"].DelegationCA = ca })
	h := sha256.Sum256([]byte("a"))
	cfg := newConfig(rt)
	cfg.Delegation.CA, cfg.Delegation.Key = ca, key
	end := time.Now().Add(4 * time.Second)
	cfg.HTTP.Authentication.Tokens = []identity.Token{{Name: "alice", SHA256: hex.EncodeToString(h[:]), Expires: end}}
	cfg.Access = integration.Access{{Users: []string{"token:alice"}, Runtimes: []string{"vm1"}, Allow: []string{"*"}}}
	s, err := mcp.New(cfg, false, slog.New(slog.DiscardHandler))
	Must(t, err)
	defer s.Close()
	hd, err := s.Handler()
	Must(t, err)
	srv := httptest.NewServer(hd)
	defer srv.Close()
	c := connect(t, &sdk.StreamableClientTransport{Endpoint: srv.URL + "/mcp", DisableStandaloneSSE: true,
		HTTPClient: &http.Client{Transport: &bearer{"a", http.DefaultTransport}}})
	ws := c.ok("workspace_create", object{})["id"]
	id := c.ok("exec_start", object{"workspace_id": ws, "command": []string{"sleep", "20"}})["execution_id"]
	c.fails("exec_wait", object{"execution_id": id, "timeout_seconds": 30}, "UNAUTHENTICATED")
	if d := time.Since(end); d < 0 || d > 5*time.Second {
		t.Errorf("answer %s after the end of the credentials", d)
	}
}

// Another process replaces continuously a directory with a link that goes outside.
func TestLocalLinks(t *testing.T) {
	rt := Start(t, nil)
	base := t.TempDir()
	dir, out := filepath.Join(base, "root"), filepath.Join(base, "outside")
	Must(t, os.MkdirAll(dir, 0755))
	Must(t, os.MkdirAll(out, 0755))
	Must(t, os.WriteFile(filepath.Join(out, "private"), []byte("x"), 0600))
	Must(t, os.MkdirAll(filepath.Join(dir, "real"), 0755))
	Must(t, os.WriteFile(filepath.Join(dir, "real", "public"), []byte("x"), 0644))
	Must(t, os.Symlink("real", filepath.Join(dir, "sub")))
	c, _ := local(t, rt, func(c *mcp.Config) { c.Local.Roots = []mcp.Root{{Name: "work", Path: dir}} })
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			target := []string{"real", out}[i%2]
			_ = os.Symlink(target, filepath.Join(dir, "tmp"))
			_ = os.Rename(filepath.Join(dir, "tmp"), filepath.Join(dir, "sub"))
			time.Sleep(200 * time.Microsecond)
		}
	}()
	ws := c.ok("workspace_create", object{})["id"]
	c.ok("file_write", object{"workspace_id": ws, "path": "o/written", "content": "x"})
	var up, down, valid int
	n := 100
	for i := 0; i < n; i++ {
		dst := "up" + time.Now().Format("150405.000000")
		a, e := c.tool("archive_upload", object{"workspace_id": ws, "source": "work:sub", "destination": dst})
		if e != "" {
			continue
		}
		for j := 0; j < 200; j++ {
			if s := c.ok("transfer_status", object{"transfer_id": a["transfer_id"]})["state"]; s != "TRANSFER_STATE_RUNNING" && s != "TRANSFER_STATE_PENDING" {
				break
			}
			time.Sleep(2 * time.Millisecond)
		}
		if _, e := c.tool("file_stat", object{"workspace_id": ws, "path": dst + "/private"}); e == "" {
			up++
		} else if _, e := c.tool("file_stat", object{"workspace_id": ws, "path": dst + "/public"}); e == "" {
			valid++
		}
	}
	for i := 0; i < n; i++ {
		if _, e := c.tool("archive_fetch", object{"workspace_id": ws, "source": "o", "destination": "work:sub/new"}); e != "" {
			continue
		}
		time.Sleep(15 * time.Millisecond)
		if _, err := os.Stat(filepath.Join(out, "new/written")); err == nil {
			down++
			Must(t, os.RemoveAll(filepath.Join(out, "new")))
		}
	}
	close(stop)
	<-done
	if up+down > 0 || valid == 0 {
		t.Errorf("files read outside of the root %d, written %d, valid uploads %d", up, down, valid)
	}
	left, err := filepath.Glob(filepath.Join(dir, "real", ".pawaanpu-*"))
	if err != nil || len(left) > 0 {
		t.Errorf("temporary directories not removed: %v %v", left, err)
	}
	if _, err := os.Stat(filepath.Join(dir, "real/new/written")); err != nil {
		t.Error(err)
	}
}
