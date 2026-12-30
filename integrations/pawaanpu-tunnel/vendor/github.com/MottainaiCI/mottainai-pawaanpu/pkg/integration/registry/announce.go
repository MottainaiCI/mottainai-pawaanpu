/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package registry

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/pki"
)

// Registration is the body of a registration request.
type Registration struct {
	Labels     map[string]string `json:"labels,omitempty"`
	Endpoint   Endpoint          `json:"endpoint"`
	TTLSeconds uint32            `json:"ttl_seconds,omitempty"`
}

// AnnounceConfig is the gateway that receives the registrations.
type AnnounceConfig struct {
	URL string `yaml:"url"` // Of the gateway, empty: disabled.
	// Certificate of the registrar and CA of the gateway.
	Cert string `yaml:"cert"`
	Key  string `yaml:"key"`
	CA   string `yaml:"ca"`
	// Address of this component for the gateway.
	Host     string        `yaml:"host"`
	Interval time.Duration `yaml:"interval"`
}

// Announcer keeps the runtimes of a relay or of a host registered.
type Announcer struct {
	cfg    AnnounceConfig
	client *http.Client
	log    *slog.Logger
	list   func() []Runtime
}

// NewAnnouncer creates an announcer. list returns the runtimes available.
func NewAnnouncer(cfg AnnounceConfig, list func() []Runtime, log *slog.Logger) (*Announcer, error) {
	u, err := url.Parse(cfg.URL)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return nil, fmt.Errorf("invalid URL of the gateway %q: https is mandatory", cfg.URL)
	}
	if cfg.Host == "" {
		return nil, errors.New("announce.host is mandatory")
	}
	t, err := pki.ClientTLS(cfg.Cert, cfg.Key, cfg.CA, "")
	if err != nil {
		return nil, err
	}
	t.NextProtos = nil
	if cfg.Interval < 5*time.Second {
		cfg.Interval = 20 * time.Second
	}
	return &Announcer{cfg: cfg, list: list, log: log, client: &http.Client{Timeout: 10 * time.Second,
		Transport: &http.Transport{TLSClientConfig: t, ForceAttemptHTTP2: true, TLSHandshakeTimeout: 5 * time.Second,
			MaxIdleConnsPerHost: 2, IdleConnTimeout: 90 * time.Second},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}

func (a *Announcer) request(ctx context.Context, method, id string, body interface{}) error {
	data, err := json.Marshal(body)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, method,
		strings.TrimSuffix(a.cfg.URL, "/")+"/api/v1/runtimes/"+id+"/registration", bytes.NewReader(data))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := a.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	msg, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("%s: %s", resp.Status, bytes.TrimSpace(msg))
	}
	return nil
}

// Run registers the runtimes until the end of the context, and then removes
// them.
func (a *Announcer) Run(ctx context.Context) {
	known := map[string]bool{}
	t := time.NewTicker(a.cfg.Interval)
	defer t.Stop()
	for {
		current := map[string]bool{}
		for _, r := range a.list() {
			err := a.request(ctx, http.MethodPut, r.ID, Registration{Labels: r.Labels, Endpoint: r.Endpoint,
				TTLSeconds: uint32(3 * a.cfg.Interval / time.Second)})
			if err != nil {
				a.log.Warn("registration failed", "runtime", r.ID, "error", err)
				if !known[r.ID] {
					continue
				}
			}
			current[r.ID] = true
		}
		for id := range known {
			if !current[id] {
				a.remove(ctx, id)
			}
		}
		known = current
		select {
		case <-ctx.Done():
			cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer cancel()
			for id := range known {
				a.remove(cctx, id)
			}
			return
		case <-t.C:
		}
	}
}

func (a *Announcer) remove(ctx context.Context, id string) {
	if err := a.request(ctx, http.MethodDelete, id, struct{}{}); err != nil {
		a.log.Warn("error on remove registration", "runtime", id, "error", err)
	}
}
