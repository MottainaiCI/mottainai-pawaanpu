/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package tunnel

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"github.com/MottainaiCI/mottainai-pawaanpu/internal/forward"
)

// Planes are the names of the planes.
var Planes = []string{"control", "data", "events"}

const maxBackoff = 30 * time.Second

// Target contains the addresses of a runtime: the directory of its sockets, or
// the host and the ports of the planes.
type Target struct {
	Directory string
	Host      string
	Ports     [3]uint16
}

func (t Target) address(plane int) (network, address string) {
	if t.Directory != "" {
		return "unix", path.Join(t.Directory, Planes[plane]+".sock")
	}
	return "tcp", net.JoinHostPort(t.Host, strconv.Itoa(int(t.Ports[plane])))
}

// Options of the tunnels.
type Options struct {
	Log *slog.Logger
	// OnState is called when a plane is connected or disconnected.
	OnState func(plane string, connected bool)
}

func (o Options) state(plane string, connected bool) {
	if o.OnState != nil {
		o.OnState(plane, connected)
	}
}

// eachPlane keeps an independent connection for every plane until the end of
// the context. f must return when its connection is closed.
func eachPlane(ctx context.Context, r *Remote, o Options, f func(ctx context.Context, c *Client, plane int, ready func()) error) {
	var wg sync.WaitGroup
	for i, name := range Planes {
		wg.Add(1)
		go func() {
			defer wg.Done()
			backoff := time.Second
			for ctx.Err() == nil {
				connected := false
				c, err := r.Connect(ctx)
				if err == nil {
					stop := context.AfterFunc(ctx, c.Close)
					err = f(ctx, c, i, func() {
						connected, backoff = true, time.Second
						o.Log.Info("plane connected", "plane", name, "remote", r.Name)
						o.state(name, true)
					})
					stop()
					c.Close()
				}
				if ctx.Err() != nil {
					return
				}
				if connected {
					o.state(name, false)
				}
				o.Log.Warn("plane disconnected", "plane", name, "remote", r.Name, "error", err)
				// The jitter avoids that all the runtimes return together.
				select {
				case <-ctx.Done():
				case <-time.After(backoff/2 + rand.N(backoff/2)):
				}
				backoff = min(backoff*2, maxBackoff)
			}
		}()
	}
	wg.Wait()
}

// tlsOnly verifies that a stream of the relay starts with a TLS record. Without
// it a compromised relay could talk directly with a runtime that trusts the
// local processes.
func tlsOnly(c net.Conn) (net.Conn, error) {
	first := make([]byte, 1)
	if _, err := io.ReadFull(c, first); err != nil {
		return nil, err
	}
	if first[0] != 0x16 {
		return nil, errors.New("the stream is not TLS")
	}
	return &firstByte{Conn: c, first: first}, nil
}

type firstByte struct {
	net.Conn
	first []byte
}

func (c *firstByte) Read(p []byte) (int, error) {
	if len(c.first) > 0 && len(p) > 0 {
		p[0], c.first = c.first[0], nil
		return 1, nil
	}
	return c.Conn.Read(p)
}

func (c *firstByte) CloseWrite() error {
	if w, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return w.CloseWrite()
	}
	return errClosed
}

// Reverse publishes a runtime on a pawaanpu-relay: the relay opens the streams
// of the clients over the connections started from here. The TLS connections
// aren't terminated, so the client and the runtime authenticate each other.
func Reverse(ctx context.Context, relay *Remote, runtime Target, o Options) {
	var streams sync.WaitGroup
	defer streams.Wait()
	eachPlane(ctx, relay, o, func(ctx context.Context, c *Client, plane int, ready func()) error {
		l, err := c.ListenUnix("/" + Planes[plane])
		if err != nil {
			return fmt.Errorf("the relay refuses the plane: %w", err)
		}
		defer l.Close()
		ready()
		for {
			remote, err := l.Accept()
			if err != nil {
				return err
			}
			streams.Add(1)
			go func() {
				defer streams.Done()
				defer remote.Close()
				if err := reverse(ctx, remote, runtime, plane); err != nil && ctx.Err() == nil {
					o.Log.Warn("stream refused", "plane", Planes[plane], "error", err)
				}
			}()
		}
	})
}

func reverse(ctx context.Context, remote net.Conn, runtime Target, plane int) error {
	t := time.AfterFunc(defaultTimeout, func() { remote.Close() })
	src, err := tlsOnly(remote)
	t.Stop()
	if err != nil {
		return err
	}
	d := net.Dialer{Timeout: 5 * time.Second}
	network, address := runtime.address(plane)
	local, err := d.DialContext(ctx, network, address)
	if err != nil {
		return err
	}
	defer local.Close()
	forward.Pipe(src, local)
	return nil
}

// Forward creates on a local directory the sockets of a runtime reachable from
// a SSH remote. The directory must not exist or be empty: it's accessible
// only by the user, because who can use the sockets is, for a runtime without
// TLS on its sockets, the user of the SSH connection.
func Forward(ctx context.Context, remote *Remote, runtime Target, dir string, o Options) error {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) > 0 {
		return errors.Join(err, fmt.Errorf("the directory %s is not empty", dir))
	}
	if err := os.Chmod(dir, 0700); err != nil {
		return err
	}
	listeners := make([]net.Listener, len(Planes))
	clients, mu := make([]*Client, len(Planes)), sync.Mutex{}
	for i, name := range Planes {
		l, err := net.Listen("unix", filepath.Join(dir, name+".sock"))
		if err != nil {
			for _, l := range listeners[:i] {
				l.Close()
			}
			return err
		}
		listeners[i] = l
	}
	var wg sync.WaitGroup
	for i, l := range listeners {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				local, err := l.Accept()
				if err != nil {
					return
				}
				mu.Lock()
				c := clients[i]
				mu.Unlock()
				if c == nil {
					local.Close() // The client retries.
					continue
				}
				wg.Add(1)
				go func() {
					defer wg.Done()
					defer local.Close()
					defer context.AfterFunc(ctx, func() { local.Close() })()
					dctx, cancel := context.WithTimeout(ctx, defaultTimeout)
					network, address := runtime.address(i)
					up, err := c.DialContext(dctx, network, address)
					cancel()
					if err != nil {
						o.Log.Warn("runtime not reachable from the remote", "plane", Planes[i], "error", err)
						return
					}
					defer up.Close()
					forward.Pipe(local, up)
				}()
			}
		}()
	}
	eachPlane(ctx, remote, o, func(ctx context.Context, c *Client, plane int, ready func()) error {
		set := func(v *Client) { mu.Lock(); clients[plane] = v; mu.Unlock() }
		set(c)
		defer set(nil)
		ready()
		return c.Wait()
	})
	for _, l := range listeners {
		l.Close()
	}
	wg.Wait()
	return os.Remove(dir)
}
