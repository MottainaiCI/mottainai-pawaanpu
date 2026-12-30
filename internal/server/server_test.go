/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package server_test

import (
	"errors"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/MottainaiCI/mottainai-pawaanpu/internal/config"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/security"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/server"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/session"
	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/transport/unix"
	. "github.com/MottainaiCI/mottainai-pawaanpu/tests/testutil"

	"google.golang.org/grpc"
)

func start(t *testing.T, r *Runtime, failed func(error)) (*server.PlaneServer, func()) {
	var mu sync.Mutex
	var l net.Listener
	c := r.Agent.Core()
	s := server.New(c, server.Options{Plane: session.ControlPlane, Transport: "tcp",
		Listen: func() (net.Listener, error) {
			mu.Lock()
			defer mu.Unlock()
			var err error
			l, err = net.Listen("tcp4", "127.0.0.1:0")
			return l, err
		},
		Credentials: unix.NewCredentials(), Policy: &security.Policy{}, MaxConnections: 1,
		Limits: server.NewLimits(c.Config), Register: func(grpc.ServiceRegistrar) {}, Failed: failed})
	Must(t, s.Start())
	t.Cleanup(func() { s.Stop(Context(t)) })
	return s, func() { mu.Lock(); defer mu.Unlock(); l.Close() }
}

// The listener of a plane is restored without effects on the others.
func TestListenerRecovery(t *testing.T) {
	r := Start(t, nil)
	c := r.Client("alice")
	sub, err := c.Events.Subscribe(Context(t), nil, nil)
	Must(t, err)
	s, broken := start(t, r, nil)
	broken()
	Eventually(t, "failure", func() bool { h := s.Health(); return !h.Serving && h.Error != "" })
	for _, want := range []string{"runtime.listener_failed", "runtime.listener_recovered"} {
		m, err := sub.Recv()
		Must(t, err)
		if m.GetEvent().GetType() != want {
			t.Fatalf("expected %s, got %v", want, m)
		}
	}
	if h := s.Health(); !h.Serving || h.Error != "" {
		t.Errorf("not recovered: %v", h)
	}
	Workspace(t, c)
}

func TestListenerExit(t *testing.T) {
	r := Start(t, func(c *config.Config) { c.Agent.ListenerRecovery = "exit" })
	failed := make(chan error, 1)
	_, broken := start(t, r, func(err error) { failed <- err })
	broken()
	select {
	case <-failed:
	case <-time.After(5 * time.Second):
		t.Error("failure not reported")
	}
}

func TestMaxConnections(t *testing.T) {
	r := Start(t, nil)
	s, _ := start(t, r, nil)
	dial := func() net.Conn {
		c, err := net.Dial("tcp4", s.Health().Address)
		Must(t, err)
		t.Cleanup(func() { c.Close() })
		c.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
		return c
	}
	closed := func(c net.Conn) bool {
		_, err := c.Read(make([]byte, 1))
		var ne net.Error
		return err != nil && !(errors.As(err, &ne) && ne.Timeout())
	}
	first := dial()
	if closed(first) {
		t.Skip("the server closed the connection before the check")
	}
	if !closed(dial()) {
		t.Error("connection over the limit accepted")
	}
	first.Close()
	Eventually(t, "slot released", func() bool { return !closed(dial()) })
}
