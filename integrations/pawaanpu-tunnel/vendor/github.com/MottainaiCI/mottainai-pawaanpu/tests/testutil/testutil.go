/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

// Package testutil starts a runtime for the tests.
package testutil

import (
	"context"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/MottainaiCI/mottainai-pawaanpu/internal/agent"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/config"
	pawaanpu "github.com/MottainaiCI/mottainai-pawaanpu/pkg/client"
	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/pki"
	eventspb "github.com/MottainaiCI/mottainai-pawaanpu/pkg/protocol/v1/events"
)

// Runtime is a daemon with the unix and TCP transports.
type Runtime struct {
	T     testing.TB
	Dir   string
	Agent *agent.Agent
	Ports pawaanpu.PlanePorts
	ca    *pki.CA
	name  string
}

// Start creates a runtime. The function modifies the configuration.
func Start(t testing.TB, modify func(*config.Config)) *Runtime {
	t.Helper()
	return StartNamed(t, pki.DefaultServerName, nil, modify)
}

// StartNamed creates a runtime with a name on its certificate. The CA is that
// of another runtime, if defined.
func StartNamed(t testing.TB, name string, ca *Runtime, modify func(*config.Config)) *Runtime {
	t.Helper()
	// t.TempDir isn't accessible by the user of the executions.
	dir, err := os.MkdirTemp("", "pwn")
	Must(t, err)
	Must(t, os.Chmod(dir, 0755))
	t.Cleanup(func() { os.RemoveAll(dir) })
	r := &Runtime{T: t, Dir: dir, name: name}
	if ca != nil {
		r.ca = ca.ca
	} else {
		r.ca, err = pki.NewCA("test CA", time.Hour)
		Must(t, err)
	}
	caPEM, _, err := r.ca.PEM()
	Must(t, err)
	Must(t, os.WriteFile(filepath.Join(dir, "ca.crt"), caPEM, 0644))
	r.issue("server", true)
	r.StartAgent(modify)
	t.Cleanup(r.Stop)
	return r
}

func (r *Runtime) issue(name string, server bool) { r.IssueFor(name, server, time.Hour) }

// CertificateAuthority returns the CA of the clients.
func (r *Runtime) CertificateAuthority() *pki.CA { return r.ca }

// IssueFor writes a certificate with a duration, also in place of another.
func (r *Runtime) IssueFor(name string, server bool, d time.Duration) {
	cert, key, err := r.ca.Issue(name, []string{"127.0.0.1", "::1", r.name}, server, d)
	Must(r.T, err)
	for _, f := range []string{name + ".crt", name + ".key"} {
		if err := os.Remove(r.path(f)); err != nil && !os.IsNotExist(err) {
			r.T.Fatal(err)
		}
	}
	Must(r.T, pki.WriteFiles(r.path(name+".crt"), r.path(name+".key"), cert, key))
}

func (r *Runtime) path(name string) string { return filepath.Join(r.Dir, name) }

// StartAgent starts the daemon, also again after Stop.
func (r *Runtime) StartAgent(modify func(*config.Config)) {
	r.T.Helper()
	cfg := config.New(nil)
	Must(r.T, cfg.Load(""))
	cfg.Agent.StateDir, cfg.Agent.RuntimeDir = r.path("state"), r.path("run")
	cfg.Transports.Unix.Directory = r.path("run")
	cfg.IsolationProfilesDir = r.path("profiles")
	cfg.Transports.Vsock.Enabled = false
	cfg.Transports.TCP.Enabled = true
	cfg.Transports.TCP.BindAddress = "127.0.0.1"
	cfg.Transports.TCP.Ports = config.PlanePorts(r.Ports)
	p := cfg.TLSProfiles["default-mtls"]
	p.Cert, p.Key, p.ClientCA = r.path("server.crt"), r.path("server.key"), r.path("ca.crt")
	cfg.Execution.User = "65534:65534"
	cfg.Execution.GracePeriod = time.Second
	if modify != nil {
		modify(cfg)
	}
	Must(r.T, cfg.Validate())
	a, err := agent.New(context.Background(), cfg, io.Discard)
	Must(r.T, err)
	Must(r.T, a.Start())
	r.Agent = a
	for _, e := range a.Core().Endpoints() {
		h := e.Health()
		if h.Name != "tcp" {
			continue
		}
		_, s, err := net.SplitHostPort(h.Address)
		Must(r.T, err)
		n, err := strconv.ParseUint(s, 10, 16)
		Must(r.T, err)
		switch h.Plane {
		case "control":
			r.Ports.Control = uint32(n)
		case "data":
			r.Ports.Data = uint32(n)
		default:
			r.Ports.Events = uint32(n)
		}
	}
}

// Stop stops the daemon.
func (r *Runtime) Stop() {
	if r.Agent != nil {
		if err := r.Agent.Stop(); err != nil {
			r.T.Errorf("error on stop: %s", err)
		}
		r.Agent = nil
	}
}

// Options returns the options of a client with a certificate.
func (r *Runtime) Options(name string) pawaanpu.Options {
	r.T.Helper()
	if _, err := os.Stat(r.path(name + ".crt")); err != nil {
		r.issue(name, false)
	}
	tls, err := pawaanpu.ClientTLS(r.path(name+".crt"), r.path(name+".key"), r.path("ca.crt"), "")
	Must(r.T, err)
	return pawaanpu.Options{TLS: tls, ClientName: name, ReconnectTimeout: 15 * time.Second}
}

// TCP returns the TCP endpoint.
func (r *Runtime) TCP() pawaanpu.Endpoint {
	return pawaanpu.Endpoint{Transport: "tcp", Host: "127.0.0.1", Ports: r.Ports}
}

// Unix returns the unix endpoint.
func (r *Runtime) Unix() pawaanpu.Endpoint {
	return pawaanpu.Endpoint{Transport: "unix", Directory: r.path("run")}
}

// Client connects a client over TCP.
func (r *Runtime) Client(name string) *pawaanpu.Client {
	r.T.Helper()
	return r.Dial(r.TCP(), r.Options(name))
}

// Dial connects a client.
func (r *Runtime) Dial(e pawaanpu.Endpoint, o pawaanpu.Options) *pawaanpu.Client {
	r.T.Helper()
	c, err := pawaanpu.Dial(Context(r.T), e, o)
	Must(r.T, err)
	r.T.Cleanup(func() { c.Close() })
	return c
}

// Context has the max duration of a test.
func Context(t testing.TB) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	t.Cleanup(cancel)
	return ctx
}

// Must stops the test on error.
func Must(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// Workspace creates a workspace.
func Workspace(t testing.TB, c *pawaanpu.Client) string {
	t.Helper()
	w, err := c.Workspaces.Create(Context(t), pawaanpu.WorkspaceOptions{Name: t.Name()})
	Must(t, err)
	return w.ID
}

// Shell starts a script.
func Shell(t testing.TB, c *pawaanpu.Client, ws, script string) *pawaanpu.Execution {
	t.Helper()
	e, err := c.Execution.Start(Context(t), pawaanpu.ExecutionOptions{WorkspaceID: ws, Command: []string{"sh", "-c", script}})
	Must(t, err)
	return e
}

// Output waits for the end of an execution and returns the output.
func Output(t testing.TB, c *pawaanpu.Client, id string) (string, int32) {
	t.Helper()
	var out writer
	end, err := c.Logs.Copy(Context(t), id, &out, &out, func(g *eventspb.LogGap) { t.Errorf("unexpected gap %v", g) })
	Must(t, err)
	return string(out), end.ExitCode
}

type writer []byte

func (w *writer) Write(p []byte) (int, error) { *w = append(*w, p...); return len(p), nil }

// Eventually waits for a condition.
func Eventually(t testing.TB, what string, f func() bool) {
	t.Helper()
	for i := 0; i < 500; i++ {
		if f() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("timeout: %s", what)
}

// Files returns the certificate and the key of a client.
func (r *Runtime) Files(name string) (cert, key string) {
	r.Options(name)
	return r.path(name + ".crt"), r.path(name + ".key")
}

// ServerFiles returns the certificate and the key of the runtime.
func (r *Runtime) ServerFiles() (cert, key string) { return r.path("server.crt"), r.path("server.key") }

// CA returns the file with the CA of the runtime and of its clients.
func (r *Runtime) CA() string { return r.path("ca.crt") }

// Delegation creates a CA for the certificates of a gateway: use it with
// tls_profiles.default-mtls.delegation_ca.
func Delegation(t testing.TB) (cert, key string) {
	t.Helper()
	ca, err := pki.NewCA("delegation CA", time.Hour)
	Must(t, err)
	c, k, err := ca.PEM()
	Must(t, err)
	dir := t.TempDir()
	cert, key = filepath.Join(dir, "ca.crt"), filepath.Join(dir, "ca.key")
	Must(t, pki.WriteFiles(cert, key, c, k))
	return
}
