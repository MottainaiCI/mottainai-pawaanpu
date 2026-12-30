/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package isolation

import (
	"net"
	"os"
	"strings"
	"sync"

	"github.com/sirupsen/logrus"
)

// Networks contains the network namespaces of the workspaces. They are created
// by the first command and closed with the workspace.
type Networks struct {
	log      *logrus.Logger
	upstream *Upstream

	mu     sync.Mutex
	closed bool
	nets   map[string]*network
}

type network struct {
	file  *os.File
	proxy *proxy
}

func (n *network) close() {
	n.file.Close()
	if n.proxy != nil {
		n.proxy.Close()
	}
}

// NewNetworks receives the proxy of the network of the machine, nil without it.
func NewNetworks(log *logrus.Logger, upstream *Upstream) *Networks {
	return &Networks{log: log, upstream: upstream, nets: map[string]*network{}}
}

// Open returns the namespace of a workspace, nil for the network of the host. The
// caller must close it.
func (n *Networks) Open(workspace string, s *Spec) (*os.File, error) {
	if s.Network == "host" {
		return nil, nil
	}
	// Opened every time: the administrator could create it again.
	if name, ok := strings.CutPrefix(s.Network, NetnsPrefix); ok {
		return openNetns(name)
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.closed {
		return nil, net.ErrClosed
	}
	w := n.nets[workspace]
	if w == nil {
		w = &network{}
		var listen func() error
		if s.Network == "proxy" {
			listen = func() error {
				l, err := net.Listen("tcp4", proxyAddress)
				if err == nil {
					w.proxy = newProxy(l, s, n.upstream, n.log.WithField("workspace", workspace))
				}
				return err
			}
		}
		var err error
		if w.file, err = newNetns(listen); err != nil {
			if w.proxy != nil {
				w.proxy.Close()
			}
			return nil, err
		}
		n.nets[workspace] = w
	}
	return dup(w.file)
}

// Remove closes the network of a workspace.
func (n *Networks) Remove(workspace string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if w := n.nets[workspace]; w != nil {
		w.close()
		delete(n.nets, workspace)
	}
}

// Close closes all the networks.
func (n *Networks) Close() {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.closed = true
	for id, w := range n.nets {
		w.close()
		delete(n.nets, id)
	}
}
