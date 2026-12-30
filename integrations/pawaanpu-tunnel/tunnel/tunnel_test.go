/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package tunnel

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/MottainaiCI/mottainai-pawaanpu/internal/config"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/forward"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/relay"
	pawaanpu "github.com/MottainaiCI/mottainai-pawaanpu/pkg/client"
	. "github.com/MottainaiCI/mottainai-pawaanpu/tests/testutil"

	"github.com/MottainaiCI/ssh-compose/pkg/helpers/socks"
	"github.com/MottainaiCI/ssh-compose/pkg/specs"
	"golang.org/x/crypto/ssh"
	"gopkg.in/yaml.v3"
)

// key creates a private key and returns also the public one.
func key(t *testing.T) (private, public string) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	Must(t, err)
	b, err := ssh.MarshalPrivateKey(priv, "")
	Must(t, err)
	s, err := ssh.NewPublicKey(pub)
	Must(t, err)
	return string(pem.EncodeToMemory(b)), strings.TrimSpace(string(ssh.MarshalAuthorizedKey(s)))
}

func remote(t *testing.T, address, private, hostKey string) *specs.Remote {
	host, port, err := net.SplitHostPort(address)
	Must(t, err)
	n, err := strconv.Atoi(port)
	Must(t, err)
	r := specs.NewRemote(host, "tcp", specs.AuthMethodPublickey, n)
	r.SetPrivateKeyRaw(private)
	r.SetUser("root")
	r.Options = map[string]string{specs.OptionHostKey: hostKey}
	return r
}

func startRelay(t *testing.T, address, hostKey string, runtimes ...relay.Runtime) *relay.Relay {
	file := filepath.Join(t.TempDir(), "host_key")
	Must(t, os.WriteFile(file, []byte(hostKey), 0600))
	c := relay.Config{Runtimes: runtimes}
	c.SSH.Address, c.SSH.HostKey = address, file
	c.Public = forward.Config{Address: "127.0.0.1", MaxConnections: 50, MaxConnectionsPerRuntime: 20}
	r, err := relay.Start(c, slog.New(slog.DiscardHandler))
	Must(t, err)
	return r
}

type states struct {
	mu sync.Mutex
	n  map[string]int
}

func (s *states) options() Options {
	s.n = map[string]int{}
	return Options{Log: slog.New(slog.DiscardHandler), OnState: func(p string, up bool) {
		s.mu.Lock()
		defer s.mu.Unlock()
		if up {
			s.n[p]++
		}
	}}
}

func (s *states) opened(plane string) int { s.mu.Lock(); defer s.mu.Unlock(); return s.n[plane] }

// background executes f until the end of the test and waits for its end.
func background(t *testing.T, f func(ctx context.Context)) context.CancelFunc {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { f(ctx); close(done) }()
	stop := func() {
		cancel()
		select {
		case <-done:
		case <-time.After(20 * time.Second):
			t.Error("the tunnel doesn't stop")
		}
	}
	t.Cleanup(stop)
	return stop
}

func target(r *Runtime) Target {
	return Target{Host: "127.0.0.1", Ports: [3]uint16{uint16(r.Ports.Control), uint16(r.Ports.Data), uint16(r.Ports.Events)}}
}

func through(r *relay.Relay, o pawaanpu.Options, name string) (pawaanpu.Endpoint, pawaanpu.Options) {
	o.TLS.ServerName = name
	p := r.Public()
	return pawaanpu.Endpoint{Transport: "tcp", Host: "127.0.0.1", Ports: pawaanpu.PlanePorts{
		Control: p.Port("control"), Data: p.Port("data"), Events: p.Port("events")}}, o
}

func TestReverse(t *testing.T) {
	hostPriv, hostPub := key(t)
	k1, p1 := key(t)
	k2, p2 := key(t)
	one := StartNamed(t, "build-1", nil, nil)
	two := StartNamed(t, "build-2", one, nil)
	authorized := []relay.Runtime{{ID: "build-1", Keys: []string{p1}}, {ID: "build-2", Keys: []string{p2}}}
	r := startRelay(t, "127.0.0.1:0", hostPriv, authorized...)
	address := r.SSHAddress()
	defer func() { r.Close() }()

	var s1, s2 states
	connect := func(k string, rt *Runtime, s *states) {
		rem, err := NewRemote("relay", remote(t, address, k, hostPub), "")
		Must(t, err)
		background(t, func(ctx context.Context) { Reverse(ctx, rem, target(rt), s.options()) })
	}
	connect(k1, one, &s1)
	connect(k2, two, &s2)
	Eventually(t, "tunnels", func() bool { l := r.Runtimes(); return l[0].Connected && l[1].Connected })

	// The runtime authenticates the original client.
	e, o := through(r, one.Options("alice"), "build-1")
	c := one.Dial(e, o)
	if n := c.Session().Session.Identity.Name; n != "cert:alice" {
		t.Errorf("unexpected identity %s", n)
	}
	ws := Workspace(t, c)
	src := t.TempDir()
	big := bytes.Repeat([]byte("0123456789abcdef"), 512<<10) // 8 MiB
	Must(t, os.WriteFile(filepath.Join(src, "big"), big, 0644))
	Must(t, c.Archives.Upload(Context(t), ws, src, "in"))
	if out, code := Output(t, c, Shell(t, c, ws, "wc -c < in/big").ID); strings.TrimSpace(out) != fmt.Sprint(len(big)) || code != 0 {
		t.Errorf("unexpected output %q %d", out, code)
	}
	// Every name is connected to its runtime.
	e, o = through(r, one.Options("alice"), "build-2")
	i, err := one.Dial(e, o).Runtime.Info(Context(t))
	Must(t, err)
	if i.InstanceId != two.Agent.Core().InstanceID {
		t.Error("connected to the wrong runtime")
	}
	e, o = through(r, one.Options("alice"), "build-3")
	o.Timeout = time.Second
	if _, err := pawaanpu.Dial(Context(t), e, o); err == nil {
		t.Error("connected to an unknown runtime")
	}

	// The failure of a plane doesn't interrupt the others: an execution and
	// its output continue while the data plane is restored.
	x := Shell(t, c, ws, "for i in 1 2 3 4 5 6 7 8 9 10; do echo $i; sleep 0.1; done")
	control, events := s1.opened("control"), s1.opened("events")
	r.Drop("build-1", "data")
	if out, _ := Output(t, c, x.ID); !strings.HasSuffix(out, "9\n10\n") {
		t.Errorf("incomplete output %q", out)
	}
	Eventually(t, "data plane", func() bool { return s1.opened("data") == 2 })
	if s1.opened("control") != control || s1.opened("events") != events {
		t.Error("the other planes were interrupted")
	}
	Must(t, c.Archives.Fetch(Context(t), ws, "in", filepath.Join(t.TempDir(), "out")))

	// The relay is restarted: the client continues with the same session.
	x = Shell(t, c, ws, "sleep 2; echo end")
	session := c.Session().Session.Id
	public := r.Public()
	ports := [3]uint32{public.Port("control"), public.Port("data"), public.Port("events")}
	r.Close()
	file := filepath.Join(t.TempDir(), "k")
	Must(t, os.WriteFile(file, []byte(hostPriv), 0600))
	cfg := relay.Config{Runtimes: authorized}
	cfg.SSH.Address, cfg.SSH.HostKey = address, file
	cfg.Public = forward.Config{Address: "127.0.0.1", MaxConnections: 50, MaxConnectionsPerRuntime: 20}
	cfg.Public.Ports.Control, cfg.Public.Ports.Data, cfg.Public.Ports.Events = uint16(ports[0]), uint16(ports[1]), uint16(ports[2])
	r, err = relay.Start(cfg, slog.New(slog.DiscardHandler))
	Must(t, err)
	if out, code := Output(t, c, x.ID); out != "end\n" || code != 0 {
		t.Errorf("unexpected result after the restart %q %d", out, code)
	}
	if c.Session().Session.Id != session {
		t.Error("the session was lost")
	}
}

func TestReverseRefused(t *testing.T) {
	hostPriv, hostPub := key(t)
	good, pub := key(t)
	bad, otherPub := key(t)
	r := startRelay(t, "127.0.0.1:0", hostPriv, relay.Runtime{ID: "build-1", Keys: []string{pub}})
	defer r.Close()
	for name, rem := range map[string]*specs.Remote{
		"key not authorized": remote(t, r.SSHAddress(), bad, hostPub),
		"wrong host key":     remote(t, r.SSHAddress(), good, otherPub),
	} {
		c, err := NewRemote("relay", rem, "")
		Must(t, err)
		if _, err := c.Connect(Context(t)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	// Without a key the connection is refused, not accepted silently.
	rem := remote(t, r.SSHAddress(), good, "")
	known := filepath.Join(t.TempDir(), "known_hosts")
	c, err := NewRemote("relay", rem, known)
	Must(t, err)
	if _, err := c.Connect(Context(t)); err == nil {
		t.Error("host without a known key accepted")
	}
	Must(t, os.WriteFile(known, []byte(fmt.Sprintf("[127.0.0.1]:%d %s\n", rem.Port, hostPub)), 0644))
	client, err := c.Connect(Context(t))
	Must(t, err)
	defer client.Close()
	// The key of a runtime permits only the reverse forward of a plane.
	if _, err := client.NewSession(); err == nil {
		t.Error("shell on the relay")
	}
	if _, err := client.Dial("tcp", r.SSHAddress()); err == nil {
		t.Error("outgoing connection from the relay")
	}
	if _, err := client.ListenUnix("/tmp/x"); err == nil {
		t.Error("forward of a path")
	}
	_, err = client.ListenUnix("/control")
	Must(t, err)
	if _, err := client.ListenUnix("/data"); err == nil {
		t.Error("two planes on the same connection")
	}
}

// The options of ssh-compose for the host keys and for the proxy.
func TestRemoteOptions(t *testing.T) {
	hostPriv, hostPub := key(t)
	private, pub := key(t)
	r := startRelay(t, "127.0.0.1:0", hostPriv, relay.Runtime{ID: "build-1", Keys: []string{pub}})
	defer r.Close()
	dir := t.TempDir()
	known := filepath.Join(dir, "known")
	load := func(top string, modify func(*specs.Remote)) error {
		t.Helper()
		rem := remote(t, r.SSHAddress(), private, "")
		modify(rem)
		rc := specs.NewRemotesConfig()
		rc.AddRemote("relay", rem)
		data := bytes.NewBufferString(top + "\n")
		Must(t, writeRemotes(data, rc))
		Must(t, os.WriteFile(filepath.Join(dir, "config.yml"), data.Bytes(), 0600))
		c, err := LoadRemote(dir, "relay", "", "")
		if err != nil {
			return err
		}
		client, err := c.Connect(Context(t))
		if err == nil {
			client.Close()
		}
		return err
	}
	none := func(*specs.Remote) {}
	if err := load("host_key_check: insecure\nknown_hosts: "+known, none); err == nil {
		t.Error("insecure accepts an unknown host")
	}
	if exists(known) {
		t.Error("key of a refused host stored")
	}
	if err := load("host_key_check: wrong", none); err == nil {
		t.Error("invalid host_key_check accepted")
	}
	Must(t, load("host_key_check: accept-new\nknown_hosts: "+known, none))
	Must(t, load("host_key_check: strict\nknown_hosts: "+known, none))
	Must(t, load("", func(rem *specs.Remote) { rem.HostKeys = []string{hostPub} }))

	// Through a SOCKS5 server.
	l, err := net.Listen("tcp", "127.0.0.1:0")
	Must(t, err)
	var used atomic.Int32
	proxy := &socks.Server{User: "user", Pass: "secret", Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
		used.Add(1)
		return new(net.Dialer).DialContext(ctx, network, address)
	}}
	background(t, func(ctx context.Context) { _ = proxy.Serve(ctx, l) })
	with := func(auth string) error {
		return load("", func(rem *specs.Remote) {
			rem.HostKeys, rem.Proxy = []string{hostPub}, "socks5://"+auth+l.Addr().String()
		})
	}
	Must(t, with("user:secret@"))
	if used.Load() != 1 {
		t.Error("proxy not used")
	}
	if err := with("user:wrong@"); err == nil || strings.Contains(err.Error(), "wrong@") {
		t.Errorf("unexpected result with a wrong password: %v", err)
	}
}

// A compromised relay can't use the local trust of the unix sockets.
func TestReverseOnlyTLS(t *testing.T) {
	rt := Start(t, nil)
	a, b := net.Pipe()
	done := make(chan error, 1)
	go func() { done <- reverse(Context(t), b, Target{Directory: rt.Dir + "/run"}, 0) }()
	_, err := a.Write([]byte("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")[:1])
	Must(t, err)
	if err := <-done; err == nil || !strings.Contains(err.Error(), "not TLS") {
		t.Errorf("plain connection forwarded: %v", err)
	}
}

// embedded is a SSH server with the outgoing channels of OpenSSH, used where
// sshd isn't installed.
func embedded(t *testing.T, authorized string) (address, hostKey string) {
	priv, pub := key(t)
	signer, err := ssh.ParsePrivateKey([]byte(priv))
	Must(t, err)
	allowed, _, _, _, err := ssh.ParseAuthorizedKey([]byte(authorized))
	Must(t, err)
	cfg := &ssh.ServerConfig{PublicKeyCallback: func(_ ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
		if !bytes.Equal(k.Marshal(), allowed.Marshal()) {
			return nil, errors.New("refused")
		}
		return nil, nil
	}}
	cfg.AddHostKey(signer)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	Must(t, err)
	t.Cleanup(func() { l.Close() })
	channel := func(n ssh.NewChannel) {
		var c net.Conn
		var err error
		switch n.ChannelType() {
		case "direct-tcpip":
			var p struct {
				Host  string
				Port  uint32
				OHost string
				OPort uint32
			}
			if err = ssh.Unmarshal(n.ExtraData(), &p); err == nil {
				c, err = net.Dial("tcp", net.JoinHostPort(p.Host, fmt.Sprint(p.Port)))
			}
		case "direct-streamlocal@openssh.com":
			var p struct {
				Path, Reserved string
				Port           uint32
			}
			if err = ssh.Unmarshal(n.ExtraData(), &p); err == nil {
				c, err = net.Dial("unix", p.Path)
			}
		default:
			err = errors.New("not supported")
		}
		if err != nil {
			n.Reject(ssh.ConnectionFailed, err.Error())
			return
		}
		ch, reqs, err := n.Accept()
		if err != nil {
			c.Close()
			return
		}
		go ssh.DiscardRequests(reqs)
		go func() { io.Copy(ch, c); ch.Close() }()
		io.Copy(c, ch)
		c.Close()
	}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				_, chans, reqs, err := ssh.NewServerConn(c, cfg)
				if err != nil {
					return
				}
				go ssh.DiscardRequests(reqs)
				for n := range chans {
					go channel(n)
				}
			}()
		}
	}()
	return l.Addr().String(), pub
}

// sshd starts OpenSSH, to verify also the interoperability.
func sshd(t *testing.T, authorized string) (address, hostKey string) {
	bin, err := exec.LookPath("sshd")
	if err != nil {
		if bin = "/usr/sbin/sshd"; !exists(bin) {
			t.Log("sshd not available: using the embedded server")
			return embedded(t, authorized)
		}
	}
	// Debian and Ubuntu have it only when their service is active.
	if os.Mkdir("/run/sshd", 0755) == nil {
		t.Cleanup(func() { os.Remove("/run/sshd") })
	}
	dir, err := os.MkdirTemp("", "pwsshd")
	Must(t, err)
	t.Cleanup(func() { os.RemoveAll(dir) })
	priv, pub := key(t)
	Must(t, os.WriteFile(filepath.Join(dir, "host"), []byte(priv), 0600))
	Must(t, os.WriteFile(filepath.Join(dir, "authorized"), []byte(authorized+"\n"), 0600))
	l, err := net.Listen("tcp", "127.0.0.1:0")
	Must(t, err)
	address = l.Addr().String()
	_, port, _ := net.SplitHostPort(address)
	l.Close()
	var log bytes.Buffer
	cmd := exec.Command(bin, "-D", "-e", "-f", "/dev/null", "-p", port, "-h", filepath.Join(dir, "host"),
		"-o", "ListenAddress=127.0.0.1", "-o", "AuthorizedKeysFile="+filepath.Join(dir, "authorized"),
		"-o", "StrictModes=no", "-o", "PidFile=none", "-o", "PermitRootLogin=prohibit-password", "-o", "PasswordAuthentication=no")
	cmd.Stderr = &log
	Must(t, cmd.Start())
	t.Cleanup(func() {
		cmd.Process.Kill()
		_ = cmd.Wait()
		if t.Failed() {
			t.Logf("sshd: %s", log.String())
		}
	})
	Eventually(t, "sshd", func() bool {
		c, err := net.Dial("tcp", address)
		if err == nil {
			c.Close()
		}
		return err == nil
	})
	return address, pub
}

func exists(f string) bool { _, err := os.Stat(f); return err == nil }

func TestForward(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("the test uses the root user of sshd")
	}
	priv, pub := key(t)
	hop, hopKey := sshd(t, pub)
	last, lastKey := sshd(t, pub)
	rt := Start(t, func(c *config.Config) {})
	conf := t.TempDir()
	rem := remote(t, last, priv, lastKey)
	rem.Chain = []specs.Remote{*remote(t, hop, priv, hopKey)}
	rc := specs.NewRemotesConfig()
	rc.AddRemote("vm", rem)
	rc.SetDefault("vm")
	data := new(bytes.Buffer)
	Must(t, writeRemotes(data, rc))
	Must(t, os.WriteFile(filepath.Join(conf, "config.yml"), data.Bytes(), 0600))
	loaded, err := LoadRemote(conf, "", "", "")
	Must(t, err)
	if len(loaded.hops) != 2 {
		t.Fatalf("%d hops", len(loaded.hops))
	}
	for name, tg := range map[string]Target{"unix": {Directory: rt.Dir + "/run"}, "tcp": target(rt)} {
		t.Run(name, func(t *testing.T) {
			base, err := os.MkdirTemp("", "pwfwd")
			Must(t, err)
			defer os.RemoveAll(base)
			dir := filepath.Join(base, "s")
			var s states
			o := s.options()
			stop := background(t, func(ctx context.Context) {
				if err := Forward(ctx, loaded, tg, dir, o); err != nil {
					t.Error(err)
				}
			})
			Eventually(t, "planes", func() bool { return s.opened("control")*s.opened("data")*s.opened("events") > 0 })
			opts, want := rt.Options("alice"), "cert:alice"
			if name == "unix" {
				opts.TLS, want = nil, "uid:0" // The user of the SSH connection.
			} else {
				opts.TLS.ServerName = "127.0.0.1"
			}
			c := rt.Dial(pawaanpu.Endpoint{Transport: "unix", Directory: dir}, opts)
			if n := c.Session().Session.Identity.Name; n != want {
				t.Errorf("unexpected identity %s", n)
			}
			ws := Workspace(t, c)
			if out, _ := Output(t, c, Shell(t, c, ws, "echo remote").ID); out != "remote\n" {
				t.Errorf("unexpected output %q", out)
			}
			c.Close()
			stop()
			if exists(dir) {
				t.Error("directory of the sockets not removed")
			}
		})
	}
}

func writeRemotes(w *bytes.Buffer, rc *specs.RemotesConfig) error {
	e := yaml.NewEncoder(w)
	defer e.Close()
	return e.Encode(rc)
}
