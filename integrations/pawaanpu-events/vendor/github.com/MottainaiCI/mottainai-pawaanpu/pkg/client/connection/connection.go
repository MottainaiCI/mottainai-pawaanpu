/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

// Package connection opens the connections to the planes. Every plane has its
// own physical connections, with an independent reconnection.
package connection

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"math"
	"net"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/pki"
	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/transport/tcp"
	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/transport/unix"
	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/transport/vsock"

	"google.golang.org/grpc"
	"google.golang.org/grpc/backoff"
	"google.golang.org/grpc/connectivity"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/keepalive"
)

// PlanePorts contains the ports of the planes, 0 for the defaults.
type PlanePorts struct{ Control, Data, Events uint32 }

// Endpoint is the address of a runtime.
type Endpoint struct {
	// Transport is vsock, tcp or unix.
	Transport string
	CID       uint32 // vsock
	Host      string // tcp
	Directory string // unix, default /run/mottainai-pawaanpu
	Ports     PlanePorts
}

func or(v, def uint32) uint32 {
	if v == 0 {
		return def
	}
	return v
}

type dialer func(ctx context.Context) (net.Conn, error)

// dialers returns the functions to connect to the control, data and events
// planes.
func (e Endpoint) dialers() ([3]dialer, error) {
	var ans [3]dialer
	switch e.Transport {
	case "vsock":
		if e.CID == 0 {
			return ans, errors.New("CID of the endpoint not defined")
		}
		for i, p := range []uint32{or(e.Ports.Control, 5000), or(e.Ports.Data, 5001), or(e.Ports.Events, 5002)} {
			ans[i] = func(ctx context.Context) (net.Conn, error) { return vsock.Dial(ctx, e.CID, p) }
		}
	case "tcp":
		if e.Host == "" {
			return ans, errors.New("host of the endpoint not defined")
		}
		for i, p := range []uint32{or(e.Ports.Control, 8443), or(e.Ports.Data, 8444), or(e.Ports.Events, 8445)} {
			addr := net.JoinHostPort(e.Host, strconv.FormatUint(uint64(p), 10))
			ans[i] = func(ctx context.Context) (net.Conn, error) { return tcp.Dial(ctx, addr) }
		}
	case "unix":
		dir := e.Directory
		if dir == "" {
			dir = "/run/mottainai-pawaanpu"
		}
		for i, n := range []string{"control.sock", "data.sock", "events.sock"} {
			ans[i] = func(ctx context.Context) (net.Conn, error) { return unix.Dial(ctx, filepath.Join(dir, n)) }
		}
	default:
		return ans, fmt.Errorf("unsupported transport %q", e.Transport)
	}
	return ans, nil
}

// Options of the connections.
type Options struct {
	TLS             *tls.Config // Mandatory for vsock and tcp, optional for unix.
	DataConnections int
	DialOptions     []grpc.DialOption
	Unary           []grpc.UnaryClientInterceptor
	Stream          []grpc.StreamClientInterceptor
}

// Set contains the connections to a runtime.
type Set struct {
	Control *grpc.ClientConn
	Events  *grpc.ClientConn
	data    []*grpc.ClientConn
	next    atomic.Uint32
}

// Open prepares the connections. They are established in background and, if
// interrupted, every one is restored independently.
func Open(e Endpoint, o Options) (*Set, error) {
	dialers, err := e.dialers()
	if err != nil {
		return nil, err
	}
	var creds credentials.TransportCredentials
	if e.Transport == "unix" && o.TLS == nil {
		creds = unix.NewCredentials()
	} else {
		if o.TLS == nil {
			return nil, fmt.Errorf("the transport %s requires the TLS configuration", e.Transport)
		}
		c := o.TLS.Clone()
		if c.InsecureSkipVerify {
			return nil, errors.New("the verification of the runtime certificate can't be disabled")
		}
		if c.ServerName == "" {
			// A CID isn't a name: the certificate of the runtime uses a
			// conventional one.
			c.ServerName = pki.DefaultServerName
			if e.Transport == "tcp" {
				c.ServerName = e.Host
			}
		}
		creds = credentials.NewTLS(c)
	}
	open := func(d dialer) (*grpc.ClientConn, error) {
		opts := append([]grpc.DialOption{
			grpc.WithTransportCredentials(creds),
			grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return d(ctx) }),
			// The runtime defines the limits of the messages.
			grpc.WithDefaultCallOptions(grpc.MaxCallRecvMsgSize(math.MaxInt32)),
			grpc.WithDisableRetry(), grpc.WithDisableServiceConfig(), grpc.WithIdleTimeout(0),
			grpc.WithKeepaliveParams(keepalive.ClientParameters{Time: 20 * time.Second, Timeout: 20 * time.Second}),
			grpc.WithConnectParams(grpc.ConnectParams{MinConnectTimeout: 5 * time.Second,
				Backoff: backoff.Config{BaseDelay: 200 * time.Millisecond, Multiplier: 1.6, Jitter: 0.2, MaxDelay: 5 * time.Second}}),
			grpc.WithChainUnaryInterceptor(o.Unary...), grpc.WithChainStreamInterceptor(o.Stream...),
		}, o.DialOptions...)
		return grpc.NewClient("passthrough:///"+pki.DefaultServerName, opts...)
	}
	s := &Set{}
	if s.Control, err = open(dialers[0]); err != nil {
		return nil, err
	}
	if s.Events, err = open(dialers[2]); err != nil {
		s.Close()
		return nil, err
	}
	for i := 0; i < max(o.DataConnections, 1); i++ {
		c, err := open(dialers[1])
		if err != nil {
			s.Close()
			return nil, err
		}
		s.data = append(s.data, c)
	}
	return s, nil
}

// Data returns a connection of the pool.
func (s *Set) Data() *grpc.ClientConn { return s.data[int(s.next.Add(1))%len(s.data)] }

// State returns the state of the connections of every plane.
func (s *Set) State() (control, data, events connectivity.State) {
	data = connectivity.Shutdown
	for _, c := range s.data {
		if st := c.GetState(); st == connectivity.Ready || data == connectivity.Shutdown {
			data = st
		}
	}
	return s.Control.GetState(), data, s.Events.GetState()
}

// Close closes all the connections.
func (s *Set) Close() {
	for _, c := range append([]*grpc.ClientConn{s.Control, s.Events}, s.data...) {
		if c != nil {
			c.Close()
		}
	}
}
