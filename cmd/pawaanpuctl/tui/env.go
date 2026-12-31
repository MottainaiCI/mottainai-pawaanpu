/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

// Package tui is the interactive terminal UI of pawaanpuctl, with the same keys
// of that of mottainai-cli:
//
//   - the views are a stack: profiles, guests of a host, workspaces, executions
//     and their logs. Enter goes down and esc returns;
//   - commands with ":" to change view, filter of the rows with "/", automatic
//     refresh and read-only mode.
//
// The shells and the terminals of the executions are the commands of pawaanpuctl:
// the UI is suspended until their end.
package tui

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"time"

	pawaanpu "github.com/MottainaiCI/mottainai-pawaanpu/pkg/client"
	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/integration/host"
)

// callTimeout is the max duration of an operation started by the UI.
const callTimeout = 30 * time.Second

// Profile is a connection. It never contains the content of the credentials.
type Profile struct {
	Name       string `json:"name"`
	Endpoint   string `json:"endpoint,omitempty"`
	Ports      string `json:"ports,omitempty"`
	Host       string `json:"host,omitempty"`
	Guest      string `json:"guest,omitempty"`
	Cert       string `json:"cert,omitempty"`
	Key        string `json:"key,omitempty"`
	CA         string `json:"ca,omitempty"`
	ServerName string `json:"server_name,omitempty"`
}

// Backend opens the connections of the profiles.
type Backend interface {
	Profiles() ([]Profile, error)
	// Host returns the client of the management of the host of a profile.
	Host(p Profile) (*host.Client, error)
	// Dial connects to the endpoint of a profile.
	Dial(ctx context.Context, p Profile) (*pawaanpu.Client, error)
	// DialGuest connects to a running guest of the host.
	DialGuest(ctx context.Context, h *host.Client, g *host.Guest) (*pawaanpu.Client, error)
	// Command returns a command of pawaanpuctl with the connection.
	Command(p Profile, guest string, args ...string) *exec.Cmd
}

// Env is the state shared by the views. The operations in progress use a copy, so
// it's changed only by the main loop.
type Env struct {
	Backend Backend
	// ReadOnly disables the actions that change something.
	ReadOnly bool

	Profile *Profile // nil before the selection.
	Host    *host.Client
	// Guest is the selected guest, "" with the endpoint of the profile.
	Guest   string
	Runtime *pawaanpu.Client
}

func callContext() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), callTimeout)
}

func (e *Env) host() (*host.Client, error) {
	switch {
	case e.Profile == nil:
		return nil, errors.New("select a profile first")
	case e.Host == nil:
		return nil, fmt.Errorf("the profile %s has no host", e.Profile.Name)
	}
	return e.Host, nil
}

func (e *Env) runtime() (*pawaanpu.Client, error) {
	switch {
	case e.Profile == nil:
		return nil, errors.New("select a profile first")
	case e.Runtime == nil:
		return nil, errors.New("select a guest first")
	}
	return e.Runtime, nil
}

// connect returns the environment of another connection. Without a guest it's that of
// the endpoint of the profile, or only that of the host.
func (e Env) connect(p Profile, guest string) (Env, error) {
	sameHost := e.Host != nil && e.Profile != nil && *e.Profile == p
	n := Env{Backend: e.Backend, ReadOnly: e.ReadOnly, Profile: &p, Guest: guest}
	var err error
	if sameHost {
		n.Host = e.Host
	} else if p.Host != "" {
		if n.Host, err = e.Backend.Host(p); err != nil {
			return e, err
		}
	}
	ctx, cancel := callContext()
	defer cancel()
	switch {
	case guest != "":
		if n.Host == nil {
			return e, fmt.Errorf("the profile %s has no host", p.Name)
		}
		// Unlike --guest it doesn't wait for a guest that isn't running.
		var g *host.Guest
		if g, err = n.Host.Get(ctx, guest, 0); err == nil {
			if g.Access == nil && g.State != "" && g.State != host.Running {
				err = fmt.Errorf("the guest %s is in the state %s", guest, g.State)
			} else {
				n.Runtime, err = e.Backend.DialGuest(ctx, n.Host, g)
			}
		}
	case p.Host == "":
		n.Runtime, err = e.Backend.Dial(ctx, p)
	}
	if err != nil {
		if !sameHost && n.Host != nil {
			n.Host.Close()
		}
		return e, err
	}
	return n, nil
}

// release closes the connections that n doesn't use.
func (e *Env) release(n *Env) {
	if e.Runtime != nil && e.Runtime != n.Runtime {
		// It notifies the end of the session: the UI doesn't wait for it.
		go e.Runtime.Close()
	}
	if e.Host != nil && e.Host != n.Host {
		e.Host.Close()
	}
}

// Close closes the connections.
func (e *Env) Close() {
	if e.Runtime != nil {
		e.Runtime.Close()
	}
	if e.Host != nil {
		e.Host.Close()
	}
}
