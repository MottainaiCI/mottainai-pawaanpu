/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

// Package tunnel connects the planes of a runtime through SSH, with the
// remotes and the chains of hops defined on the configuration of ssh-compose.
//
// ssh-compose is used as a library: its command isn't needed. Unlike it, here
// the keys of the hosts are always verified.
package tunnel

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"time"

	"github.com/MottainaiCI/ssh-compose/pkg/executor/core"
	"github.com/MottainaiCI/ssh-compose/pkg/specs"
	"github.com/spf13/viper"
	"golang.org/x/crypto/ssh"
)

const (
	defaultTimeout    = 15 * time.Second
	keepaliveInterval = 15 * time.Second
)

// Remote is a remote of ssh-compose with its hops.
type Remote struct {
	Name string
	hops []*core.TunnelHop
}

// LoadRemote reads a remote from the directory with the config.yml of
// ssh-compose, empty for the default one. An empty name selects the default
// remote. key decrypts the configuration, if encrypted. knownHosts, optional,
// replaces the files known_hosts of the configuration.
func LoadRemote(dir, name, key, knownHosts string) (*Remote, error) {
	if dir == "" {
		var err error
		if dir, err = specs.GetSshCRemotesDefaultConfDir(); err != nil {
			return nil, err
		}
	}
	cfg := specs.NewSshComposeConfig(viper.New())
	cfg.GetSecurity().Key = key
	rc, err := specs.RemotesConfigFromFile(filepath.Join(dir, "config.yml"), cfg)
	if err != nil {
		return nil, fmt.Errorf("error on load the ssh-compose remotes: %w", err)
	}
	if name == "" {
		name = rc.GetDefault()
	}
	if !rc.HasRemote(name) {
		return nil, fmt.Errorf("ssh-compose remote %q not found", name)
	}
	return NewRemote(name, rc.GetRemote(name), knownHosts)
}

// NewRemote creates the chain of hops: the last one is the remote. The value
// insecure of host_key_check, default of ssh-compose, is handled as strict.
func NewRemote(name string, r *specs.Remote, knownHosts string) (*Remote, error) {
	ans := &Remote{Name: name}
	add := func(c *specs.Remote, p *specs.HostKeyPolicy) error {
		if knownHosts != "" {
			p.KnownHosts = knownHosts
		}
		if p.Check == "" || p.Check == specs.HostKeyCheckInsecure {
			p.Check = specs.HostKeyCheckStrict
		}
		h, err := core.NewTunnelHop(c)
		if err == nil {
			err = p.Validate()
		}
		if err != nil {
			return fmt.Errorf("remote %s: %w", name, err)
		}
		h.HostKey = p
		if h.TimeoutSecs == nil || *h.TimeoutSecs == 0 {
			t := uint(defaultTimeout / time.Second)
			h.TimeoutSecs = &t
		}
		ans.hops = append(ans.hops, h)
		return nil
	}
	policy := r.GetHostKeyPolicy(nil)
	for _, c := range r.GetChain() {
		if err := add(&c, c.GetHostKeyPolicy(policy)); err != nil {
			return nil, err
		}
	}
	if err := add(r, policy); err != nil {
		return nil, err
	}
	return ans, nil
}

// Client is a SSH connection with its hops.
type Client struct {
	*ssh.Client
	hops []*ssh.Client
	stop chan struct{}
}

// Close closes also the connections to the hops.
func (c *Client) Close() {
	select {
	case <-c.stop:
		return
	default:
		close(c.stop)
	}
	for i := len(c.hops) - 1; i >= 0; i-- {
		c.hops[i].Close()
	}
}

// Connect opens a connection to the remote, through all its hops. The
// connection is closed if the remote doesn't answer to the keepalives.
func (r *Remote) Connect(ctx context.Context) (*Client, error) {
	c := &Client{stop: make(chan struct{})}
	for _, h := range r.hops {
		cfg, err := core.NewClientConfig(h.User, h.Pass, h.PrivateKey, h.PrivateKeyPass, h.TimeoutSecs)
		var client *ssh.Client
		if err == nil {
			client, err = core.Connect(ctx, c.Client, h.Node(), cfg)
		}
		if err != nil {
			for i := len(c.hops) - 1; i >= 0; i-- {
				c.hops[i].Close()
			}
			return nil, fmt.Errorf("error on connect to %s: %w", h.Node().Address, err)
		}
		c.Client, c.hops = client, append(c.hops, client)
	}
	go c.keepalive()
	return c, nil
}

func (c *Client) keepalive() {
	t := time.NewTicker(keepaliveInterval)
	defer t.Stop()
	for {
		select {
		case <-c.stop:
			return
		case <-t.C:
		}
		answer := make(chan error, 1)
		go func() {
			_, _, err := c.SendRequest("keepalive@openssh.com", true, nil)
			answer <- err
		}()
		select {
		case <-c.stop:
			return
		case err := <-answer:
			if err == nil {
				continue
			}
		case <-time.After(keepaliveInterval):
		}
		for _, h := range c.hops {
			h.Close()
		}
		return
	}
}

var errClosed = errors.New("connection closed")
