/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package hostd

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/MottainaiCI/mottainai-pawaanpu/internal/forward"
	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/integration/host"
	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/integration/registry"
	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/pki"
	"github.com/MottainaiCI/mottainai-pawaanpu/tests/testutil"
)

type syncBuffer struct {
	sync.Mutex
	bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.Lock()
	defer b.Unlock()
	return b.Buffer.Write(p)
}

func (b *syncBuffer) String() string {
	b.Lock()
	defer b.Unlock()
	return b.Buffer.String()
}

// managed starts a host with a script for the hooks. call executes a request
// as a user.
func managed(t *testing.T, script string, set func(*Config)) (h *Host, log *syncBuffer, call func(user, method, path string) (int, string)) {
	dir := t.TempDir()
	hook := filepath.Join(dir, "hook")
	testutil.Must(t, os.WriteFile(hook, []byte("#!/bin/sh\ncd "+dir+"\n"+script), 0755))
	ca, err := pki.NewCA("test", time.Hour)
	testutil.Must(t, err)
	cert, key, err := ca.PEM()
	testutil.Must(t, err)
	file := func(name string) string { return filepath.Join(dir, name) }
	testutil.Must(t, pki.WriteFiles(file("ca.crt"), file("ca.key"), cert, key))
	issue := func(name string, server bool) {
		cert, key, err := ca.Issue(name, []string{"127.0.0.1"}, server, time.Hour)
		testutil.Must(t, err)
		testutil.Must(t, pki.WriteFiles(file(name+".crt"), file(name+".key"), cert, key))
	}
	issue("host", true)
	endpoint := registry.Endpoint{Transport: "vsock", CID: 7}
	cfg := Config{StateDir: filepath.Join(dir, "state"), Public: forward.Config{Address: "127.0.0.1", MaxConnections: 5, MaxConnectionsPerRuntime: 5},
		Guests: []Guest{{ID: "vm1", Labels: map[string]string{"os": "macaroni"}, Endpoint: endpoint}, {ID: "vm2", Endpoint: endpoint}, {ID: "db", Endpoint: endpoint}},
		Hooks:  Hooks{Start: hook, Stop: hook, Pause: hook},
		file:   "/etc/hostd-test.yml",
		Manage: Manage{Address: "127.0.0.1:0", Cert: file("host.crt"), Key: file("host.key"), ClientCA: file("ca.crt"), Access: []ManageRule{
			{Users: []string{"alice"}, Guests: []string{"vm*"}, Actions: []string{"*"}},
			{Users: []string{"bob"}, Guests: []string{"vm1"}, Actions: []string{"start"}},
			{Users: []string{"eve"}, Guests: []string{"vm1"}},
		}}}
	if set != nil {
		set(&cfg)
	}
	log = &syncBuffer{}
	h, err = Start(cfg, slog.New(slog.NewJSONHandler(log, nil)))
	testutil.Must(t, err)
	t.Cleanup(h.Close)
	addr, stop, err := h.StartManage()
	testutil.Must(t, err)
	t.Cleanup(stop)
	return h, log, func(user, method, path string) (int, string) {
		if _, err := os.Stat(file(user + ".crt")); err != nil {
			issue(user, false)
		}
		c, err := pki.ClientTLS(file(user+".crt"), file(user+".key"), file("ca.crt"), "127.0.0.1")
		if err != nil {
			t.Error(err)
			return 0, ""
		}
		req, _ := http.NewRequest(method, "https://"+addr+"/v1/guests"+path, nil)
		tr := &http.Transport{TLSClientConfig: c}
		defer tr.CloseIdleConnections()
		resp, err := (&http.Client{Transport: tr}).Do(req)
		if err != nil {
			return 0, err.Error()
		}
		defer resp.Body.Close()
		var b bytes.Buffer
		_, _ = b.ReadFrom(resp.Body)
		return resp.StatusCode, b.String()
	}
}

func TestHooks(t *testing.T) {
	h, log, call := managed(t, `echo "$1 $PAWAANPU_ACTION $PAWAANPU_GUEST $PAWAANPU_USER $PAWAANPU_GUEST_CID $PAWAANPU_GUEST_LABELS" >> calls
echo "$PAWAANPU_CONFIG" > config
[ "$PAWAANPU_ACTION" != pause ] || { echo "secret detail"; exit 3; }
sleep 30 & # As a machine: the end of the script must be enough.
echo $! > pid
`, nil)
	dir := filepath.Dir(h.cfg.Hooks.Start)
	for _, x := range []struct {
		user, method, path string
		status             int
		text               string
	}{
		{"alice", "POST", "/vm1/start", 200, `"action":"start"`},
		{"alice", "POST", "/vm1/pause", 502, "exit status 3"},
		{"alice", "POST", "/vm1/reboot", 501, "NOT_AVAILABLE"},
		{"alice", "POST", "/vm1/destroy", 404, "unknown action"},
		{"alice", "POST", "/vm9/start", 404, "guest vm9 not found"},
		{"alice", "POST", "/db/start", 404, "guest db not found"}, // Not visible.
		{"alice", "GET", "/vm1/start", 405, ""},
		{"bob", "POST", "/vm1/stop", 403, "PERMISSION_DENIED"},
		{"bob", "POST", "/vm2/start", 404, "NOT_FOUND"},
		{"eve", "POST", "/vm1/start", 403, "PERMISSION_DENIED"},
		{"mallory", "POST", "/vm1/start", 404, "NOT_FOUND"},
		{"host", "POST", "/vm1/start", 0, "certificate"}, // A server isn't a client.
	} {
		start := time.Now()
		status, body := call(x.user, x.method, x.path)
		if status != x.status || !strings.Contains(body, x.text) || strings.Contains(body, "secret detail") {
			t.Errorf("%+v: unexpected answer %d %s", x, status, body)
		}
		if time.Since(start) > 5*time.Second {
			t.Errorf("%+v: waited for the process of the guest", x)
		}
	}
	if data, _ := os.ReadFile(filepath.Join(dir, "config")); string(data) != "/etc/hostd-test.yml\n" {
		t.Errorf("unexpected configuration %q", data)
	}
	data, _ := os.ReadFile(filepath.Join(dir, "calls"))
	if want := "vm1 start vm1 alice 7 {\"os\":\"macaroni\"}\nvm1 pause vm1 alice 7 {\"os\":\"macaroni\"}\n"; string(data) != want {
		t.Errorf("unexpected executions of the hooks:\n%s", data)
	}
	if l := log.String(); !strings.Contains(l, "secret detail") || !strings.Contains(l, `"user":"bob"`) || strings.Count(l, `"audit":true`) != 10 {
		t.Errorf("unexpected log %s", l)
	}
	for user, want := range map[string]string{"alice": "vm1:start,stop,pause,drain,undrain vm2:start,stop,pause,drain,undrain ", "bob": "vm1:start ", "eve": "vm1: ", "mallory": ""} {
		_, body := call(user, "GET", "")
		var l struct{ Guests []host.Guest }
		testutil.Must(t, json.Unmarshal([]byte(body), &l))
		got := ""
		for _, g := range l.Guests {
			got += g.ID + ":" + strings.Join(g.Actions, ",") + " "
		}
		if got != want {
			t.Errorf("%s: unexpected guests %q", user, got)
		}
	}
}

// Only an action at a time for a guest, and with a limited duration.
func TestHookLimits(t *testing.T) {
	h, _, call := managed(t, "touch started; sleep 20\n", func(c *Config) { c.Hooks.Timeout = 2 * time.Second })
	done := make(chan string)
	go func() { _, b := call("alice", "POST", "/vm1/stop"); done <- b }()
	for i := 0; ; i++ {
		if _, err := os.Stat(filepath.Join(filepath.Dir(h.cfg.Hooks.Stop), "started")); err == nil {
			break
		} else if i > 100 {
			t.Fatal("hook not started")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if s, b := call("alice", "POST", "/vm1/start"); s != http.StatusConflict || !strings.Contains(b, "stop in progress") {
		t.Errorf("unexpected answer %d %s", s, b)
	}
	if b := <-done; !strings.Contains(b, "timeout after 2s") {
		t.Errorf("unexpected answer %s", b)
	}
}

// A guest stopped remains visible with the discovery, also without a CID.
func TestGuestStates(t *testing.T) {
	file := filepath.Join(t.TempDir(), "guests.json")
	h, _, call := managed(t, "", func(c *Config) { c.Discovery.Command = []string{"cat", file} })
	set := func(s string) error {
		testutil.Must(t, os.WriteFile(file, []byte(s), 0644))
		return h.Discover(testutil.Context(t))
	}
	testutil.Must(t, set(`[{"id":"vm3","state":"stopped"},{"id":"vm4","state":"paused","endpoint":{"transport":"vsock","cid":9}},{"id":"vm1","state":"stopped"}]`))
	h.Check(testutil.Context(t))
	_, body := call("alice", "GET", "")
	for _, s := range []string{`"id":"vm1","labels":{"os":"macaroni"},"state":"stopped"`, `"id":"vm3","state":"stopped"`, `"id":"vm4","state":"paused"`} {
		if !strings.Contains(body, s) {
			t.Errorf("%s not found in %s", s, body)
		}
	}
	if s, b := call("alice", "POST", "/vm3/start"); s != 200 {
		t.Errorf("unexpected answer %d %s", s, b)
	}
	if _, err := h.Dial(testutil.Context(t), "vm3", "control"); err != forward.ErrUnknown {
		t.Errorf("unexpected error %v", err)
	}
	for _, s := range []string{`[{"id":"vm3","state":"running"}]`, `[{"id":"vm3","state":"x","endpoint":{"transport":"vsock","cid":9}}]`, `[{"id":"../x","state":"stopped"}]`} {
		if set(s) == nil {
			t.Errorf("%s accepted", s)
		}
	}
}

func TestManageConfig(t *testing.T) {
	dir := t.TempDir()
	good, bad, plain := filepath.Join(dir, "good"), filepath.Join(dir, "bad"), filepath.Join(dir, "plain")
	for f, mode := range map[string]os.FileMode{good: 0755, bad: 0757, plain: 0644} {
		testutil.Must(t, os.WriteFile(f, nil, mode))
		testutil.Must(t, os.Chmod(f, mode))
	}
	rules := []ManageRule{{Users: []string{"a"}, Guests: []string{"*"}}}
	for text, c := range map[string]Config{
		"need manage.address":                  {Hooks: Hooks{Start: good}},
		"must be absolute":                     {Hooks: Hooks{Start: "good"}},
		"no such file":                         {Hooks: Hooks{Stop: good + "x"}},
		"modified by all":                      {Hooks: Hooks{Pause: bad}},
		"isn't an executable":                  {Hooks: Hooks{Resume: plain}},
		"access is mandatory":                  {Manage: Manage{Address: "127.0.0.1:0"}},
		"unknown action":                       {Manage: Manage{Address: "127.0.0.1:0", Access: []ManageRule{{Users: []string{"a"}, Guests: []string{"*"}, Actions: []string{"format"}}}}},
		"flavors or persistent, are mandatory": {Manage: Manage{Address: "127.0.0.1:0", Access: []ManageRule{{Users: []string{"a"}}}}},
		"hooks: invalid timeout":               {Hooks: Hooks{Timeout: -1}, Manage: Manage{Address: "127.0.0.1:0", Access: rules}},
	} {
		if _, err := Start(c, slog.New(slog.DiscardHandler)); err == nil || !strings.Contains(err.Error(), text) {
			t.Errorf("%s: unexpected error %v", text, err)
		}
	}
}
