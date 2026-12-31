/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package hostd

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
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
	h, _, call := managed(t, "", func(c *Config) { c.Discovery = []Discovery{{Name: "cat", Command: []string{"cat", file}}} })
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
		"discovery[0]: invalid name":           {Discovery: []Discovery{{Command: []string{"x"}}}},
		"discovery a: command is mandatory":    {Discovery: []Discovery{{Name: "a"}}},
		"discovery a: defined more than once":  {Discovery: []Discovery{{Name: "a", Command: []string{"x"}}, {Name: "a", Command: []string{"x"}}}},
		"discovery a: invalid interval":        {Discovery: []Discovery{{Name: "a", Command: []string{"x"}, Interval: 1}}},
		"discovery a: the hooks need manage":   {Discovery: []Discovery{{Name: "a", Command: []string{"x"}, Hooks: &Hooks{Stop: good}}}},
		"discovery a: hooks.stop":              {Discovery: []Discovery{{Name: "a", Command: []string{"x"}, Hooks: &Hooks{Stop: "good"}}}},
		"hooks: invalid timeout":               {Hooks: Hooks{Timeout: -1}, Manage: Manage{Address: "127.0.0.1:0", Access: rules}},
	} {
		if _, err := Start(c, slog.New(slog.DiscardHandler)); err == nil || !strings.Contains(err.Error(), text) {
			t.Errorf("%s: unexpected error %v", text, err)
		}
	}
}

// The machines not created by this daemon are never removed: they can only be
// stopped, by the hook and only on request.
func TestExternalMachines(t *testing.T) {
	dir := testutil.FakeQEMU(t)
	calls := filepath.Join(t.TempDir(), "calls")
	h, _, call := managed(t, `echo "$1 $PAWAANPU_ACTION" >> `+calls, func(c *Config) {
		c.Flavors, c.VMs = map[string]*Flavor{"small": flavor(dir)}, VMs{StateDir: filepath.Join(t.TempDir(), "vms")}
		c.Manage.Access = []ManageRule{{Users: []string{"root"}, Guests: []string{"*"}, Actions: []string{"*", "destroy"}}}
	})
	if code, body := call("root", "DELETE", "/vm1"); code != http.StatusNotImplemented {
		t.Errorf("unexpected answer %d %s", code, body)
	}
	if h.removeVM("vm1", "", "test") {
		t.Error("external machine removed")
	}
	if code, body := call("root", "POST", "/vm1/stop"); code != http.StatusOK {
		t.Errorf("unexpected answer %d %s", code, body)
	}
	h.Close()
	if data, _ := os.ReadFile(calls); string(data) != "vm1 stop\n" {
		t.Errorf("unexpected hooks executed: %q", data)
	}
	if h.guests["vm1"] == nil || h.guests["vm2"] == nil {
		t.Error("external machines forgotten")
	}
}

// Every source has its guests, its errors and its hooks.
func TestSources(t *testing.T) {
	dir := t.TempDir()
	out := func(name string) string { return filepath.Join(dir, name) }
	hook := func(name string) string {
		f := out(name + ".sh")
		testutil.Must(t, os.WriteFile(f, []byte("#!/bin/sh\necho \"$1 $PAWAANPU_ACTION $PAWAANPU_GUEST_SOURCE\" >> "+out(name+".calls")+"\n"), 0755))
		return f
	}
	write := func(name, s string) { testutil.Must(t, os.WriteFile(out(name), []byte(s), 0644)) }
	write("a", `[{"id":"shared","endpoint":{"transport":"vsock","cid":11}},{"id":"vm-a","labels":{"os":"x","site":"y"},"endpoint":{"transport":"vsock","cid":12}}]`)
	write("b", `[{"id":"shared","endpoint":{"transport":"vsock","cid":21}},{"id":"vm-b","endpoint":{"transport":"vsock","cid":22}},{"id":"vm2","state":"paused"
,"endpoint":{"transport":"vsock","cid":23}}]`)
	write("c", `[{"id":"vm-c","endpoint":{"transport":"vsock","cid":31}}]`)
	h, log, call := managed(t, `echo "$1 $PAWAANPU_ACTION $PAWAANPU_GUEST_SOURCE" >> `+out("host.calls"), func(c *Config) {
		c.Discovery = []Discovery{
			// The first one also if it's the slowest.
			{Name: "a", Command: []string{"sh", "-c", "sleep 0.3; cat " + out("a")}, Labels: map[string]string{"site": "lab"}, Hooks: &Hooks{Stop: hook("a")}},
			{Name: "b", Command: []string{"cat", out("b")}, Hooks: &Hooks{Stop: hook("b"), Start: hook("b"), Reboot: hook("b")}},
			{Name: "c", Command: []string{"cat", out("c")}},
		}
		c.Manage.Access = []ManageRule{{Users: []string{"root"}, Guests: []string{"*"}, Actions: []string{"*"}}}
	})
	discover := func(e string) {
		t.Helper()
		err := h.Discover(testutil.Context(t))
		if e == "" && err != nil || e != "" && (err == nil || err.Error() != e) {
			t.Errorf("unexpected error %v", err)
		}
	}
	state := func() string {
		l, _ := h.State()
		s := []string{}
		for _, g := range l {
			s = append(s, g.ID+":"+g.Source)
		}
		return strings.Join(s, " ")
	}
	expect := func(e string) {
		t.Helper()
		if s := state(); s != e {
			t.Errorf("unexpected guests %s", s)
		}
	}
	conflict := "discovery b: guest shared ignored: it's already of the source a"
	discover(conflict)
	discover(conflict)
	expect("db: shared:a vm-a:a vm-b:b vm-c:c vm1: vm2:b")
	if n := strings.Count(log.String(), "already of the source"); n != 1 {
		t.Errorf("error written %d times", n)
	}
	h.mu.Lock()
	if l := h.guests["vm-a"].Labels; l["site"] != "lab" || l["os"] != "x" || h.guests["shared"].Endpoint.CID != 11 {
		t.Errorf("unexpected guests %v", l)
	}
	h.mu.Unlock()

	// The scripts of the source, without those of the host if it defines them.
	for path, status := range map[string]int{"/shared/stop": 200, "/vm-a/start": 501, "/vm-b/stop": 200, "/vm-b/pause": 501, "/vm-c/stop": 200, "/vm1/stop": 200, "/vm2/stop": 200} {
		if s, b := call("root", "POST", path); s != status {
			t.Errorf("%s: unexpected answer %d %s", path, s, b)
		}
	}
	if s, b := call("root", "GET", "/vm-a"); s != 200 || !strings.Contains(b, `"actions":["stop","drain","undrain"]`) || !strings.Contains(b, `"source":"a"`) {
		t.Errorf("unexpected answer %d %s", s, b)
	}
	for name, e := range map[string]string{"a": "shared stop a", "b": "vm-b stop b,vm2 stop b", "host": "vm-c stop c,vm1 stop "} {
		data, _ := os.ReadFile(out(name + ".calls"))
		l := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
		sort.Strings(l)
		if s := strings.Join(l, ","); s != e {
			t.Errorf("unexpected calls of %s: %s", name, s)
		}
	}

	// The failure of a source is only of its guests, that remain.
	write("a", "{")
	write("c", "[]")
	if h.Discover(testutil.Context(t)) == nil {
		t.Error("error ignored")
	}
	expect("db: shared:a vm-a:a vm-b:b vm1: vm2:b")
	l := h.Sources()
	if len(l) != 3 || l[0].Guests != 2 || l[0].Error == "" || l[0].UpdatedAt == nil || l[2].Guests != 0 || l[2].Error != "" {
		t.Errorf("unexpected sources %+v", l)
	}
	// An id released by its source can be used by another one.
	write("a", "[]")
	discover("")
	expect("db: shared:b vm-b:b vm1: vm2:b")
	// A static guest isn't removed.
	write("b", "[]")
	discover("")
	expect("db: vm1: vm2:")
	if h.guests["vm2"].State != "" {
		t.Errorf("state of a source not used: %s", h.guests["vm2"].State)
	}
}

// The sources are independent: a slow one doesn't stop the others.
func TestSlowSource(t *testing.T) {
	file := filepath.Join(t.TempDir(), "guests")
	testutil.Must(t, os.WriteFile(file, []byte("[]"), 0644))
	slow := filepath.Join(filepath.Dir(file), "slow")
	h, _, _ := managed(t, "", func(c *Config) {
		c.Discovery = []Discovery{
			{Name: "slow", Command: []string{"sh", "-c", "[ ! -e " + slow + " ] || exec sleep 60; echo '[]'"}, Interval: time.Second, Timeout: 50 * time.Second},
			{Name: "fast", Command: []string{"cat", file}, Interval: time.Second},
		}
	})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { h.loop(ctx); close(done) }()
	defer func() { cancel(); <-done }()
	time.Sleep(500 * time.Millisecond)
	testutil.Must(t, os.WriteFile(slow, nil, 0644))
	time.Sleep(1500 * time.Millisecond) // The slow command is in progress.
	testutil.Must(t, os.WriteFile(file, []byte(`[{"id":"new","endpoint":{"transport":"vsock","cid":9}}]`), 0644))
	for range 50 {
		if h.Sources()[1].Guests == 1 {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Error("the guest of the other source isn't available")
}

func TestExampleHooks(t *testing.T) {
	for name, x := range map[string]struct{ script, program, info, calls string }{
		"incus":     {"incus.sh", "incus", "ephemeral: false", "config show a|stop --timeout 60 a|"},
		"ephemeral": {"incus.sh", "incus", "ephemeral: true", "config show a|"},
		"libvirt":   {"libvirt.sh", "virsh", "Persistent:     yes", "dominfo a|shutdown a|domstate a|"},
		"transient": {"libvirt.sh", "virsh", "Persistent:     no", "dominfo a|"},
		"unknown":   {"libvirt.sh", "virsh", "", "dominfo a|"},
	} {
		dir := t.TempDir()
		testutil.Must(t, os.WriteFile(filepath.Join(dir, x.program), []byte("#!/bin/sh\nprintf '%s|' \"$*\" >> "+dir+"/calls\n"+
			"case $1 in domstate) echo 'shut off';; config|dominfo) echo '"+x.info+"';; esac\n"), 0755))
		cmd := exec.Command("../../integrations/examples/hooks/"+x.script, "a")
		cmd.Env = append(os.Environ(), "PATH="+dir+":"+os.Getenv("PATH"), "PAWAANPU_ACTION=stop", "INCUS=")
		out, err := cmd.CombinedOutput()
		if refused := name != "incus" && name != "libvirt"; refused != (err != nil) {
			t.Errorf("%s: unexpected result %v %s", name, err, out)
		}
		if data, _ := os.ReadFile(filepath.Join(dir, "calls")); string(data) != x.calls {
			t.Errorf("%s: unexpected calls %s", name, data)
		}
	}
}
