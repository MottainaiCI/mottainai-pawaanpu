/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package eventsd

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/MottainaiCI/mottainai-pawaanpu/internal/forward"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/hostd"
	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/integration/host"
	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/pki"
	"github.com/MottainaiCI/mottainai-pawaanpu/tests/testutil"
)

// The events of a host arrive to a webhook also after a restart of the daemon,
// and only once.
func TestHosts(t *testing.T) {
	dir := t.TempDir()
	file := func(n string) string { return filepath.Join(dir, n) }
	ca, err := pki.NewCA("t", time.Hour)
	testutil.Must(t, err)
	cert, key, err := ca.PEM()
	testutil.Must(t, err)
	testutil.Must(t, pki.WriteFiles(file("ca.crt"), file("ca.key"), cert, key))
	for _, n := range []string{"host", "audit", "bob"} {
		cert, key, err := ca.Issue(n, []string{"127.0.0.1"}, n == "host", time.Hour)
		testutil.Must(t, err)
		testutil.Must(t, pki.WriteFiles(file(n+".crt"), file(n+".key"), cert, key))
	}
	h, err := hostd.Start(hostd.Config{StateDir: file("host"), Public: forward.Config{Address: "127.0.0.1", MaxConnections: 5, MaxConnectionsPerRuntime: 5},
		Manage: hostd.Manage{Address: "127.0.0.1:0", Cert: file("host.crt"), Key: file("host.key"), ClientCA: file("ca.crt"), Access: []hostd.ManageRule{
			{Users: []string{"audit"}, Guests: []string{"*"}, Actions: []string{"events"}}}}}, slog.New(slog.DiscardHandler))
	testutil.Must(t, err)
	defer h.Close()
	addr, stop, err := h.StartManage()
	testutil.Must(t, err)
	defer stop()
	tc, err := pki.ClientTLS(file("bob.crt"), file("bob.key"), file("ca.crt"), "")
	testutil.Must(t, err)
	bob, err := host.New(addr, tc)
	testutil.Must(t, err)
	defer bob.Close()

	var mu sync.Mutex
	got := []map[string]any{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m := map[string]any{}
		_ = json.NewDecoder(r.Body).Decode(&m)
		mu.Lock()
		got = append(got, m)
		mu.Unlock()
	}))
	defer srv.Close()
	testutil.Must(t, os.WriteFile(file("secret"), []byte(strings.Repeat("s", 32)), 0600))
	count := func() int { mu.Lock(); defer mu.Unlock(); return len(got) }
	run := func(want int) {
		t.Helper()
		d, err := New(Config{RuntimeCA: file("ca.crt"), Cert: file("audit.crt"), Key: file("audit.key"), StateDir: file("state"),
			Hosts: []Host{{Name: "host1", Address: addr}}, Sinks: []Sink{{Name: "all", Type: "webhook", URL: srv.URL, SecretFile: file("secret"), Types: []string{"vm.*"}},
				{Name: "none", Type: "webhook", URL: srv.URL, SecretFile: file("secret"), Types: []string{"guest.*"}}}}, Builders, slog.New(slog.DiscardHandler))
		testutil.Must(t, err)
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() { d.Run(ctx); close(done) }()
		testutil.Eventually(t, "the events", func() bool { return count() >= want })
		time.Sleep(200 * time.Millisecond)
		cancel()
		<-done
		if n := count(); n != want {
			t.Errorf("unexpected number of events %d in place of %d", n, want)
		}
	}
	ctx := testutil.Context(t)
	_ = bob.Action(ctx, "vm1", "stop")
	run(1)
	_ = bob.Action(ctx, "vm2", "stop") // Without the daemon.
	run(2)
	m := got[1]
	data, _ := json.Marshal(m["data"])
	if m["source"] != "pawaanpu://hosts/host1" || m["type"] != "io.mottainai.pawaanpu.vm.denied" || m["subject"] != "vm2" ||
		!strings.Contains(string(data), `"actor":"bob"`) || !strings.Contains(string(data), "WARNING") {
		t.Errorf("unexpected message %v", m)
	}
}
