/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

// Package eventsd is the daemon that forwards the events of more runtimes to
// more external systems, everyone with its position and its retries.
package eventsd

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/MottainaiCI/mottainai-pawaanpu/internal/cmdutil"
	pawaanpu "github.com/MottainaiCI/mottainai-pawaanpu/pkg/client"
	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/integration/events"
	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/integration/host"
	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/integration/registry"
	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/pki"
	eventspb "github.com/MottainaiCI/mottainai-pawaanpu/pkg/protocol/v1/events"
)

// Sink is an external system. The credentials are always on files.
type Sink struct {
	Name string   `yaml:"name"`
	Type string   `yaml:"type"` // webhook, otlp, nats, mqtt or kafka.
	URL  string   `yaml:"url"`
	URLs []string `yaml:"urls"` // Brokers of Kafka.
	// Topic (subject for NATS). {runtime} and {type} are replaced.
	Topic string `yaml:"topic"`
	// JetStream waits for the confirmation of NATS JetStream.
	JetStream bool `yaml:"jetstream"`

	CA           string `yaml:"ca"`
	Cert         string `yaml:"cert"`
	Key          string `yaml:"key"`
	Username     string `yaml:"username"`
	PasswordFile string `yaml:"password_file"`
	TokenFile    string `yaml:"token_file"`
	SecretFile   string `yaml:"secret_file"` // Signature of the webhooks.

	Types       []string      `yaml:"types"` // Filter, i.e. execution.*
	MinSeverity string        `yaml:"min_severity"`
	Queue       int           `yaml:"queue"`
	MaxAttempts int           `yaml:"max_attempts"`
	MinBackoff  time.Duration `yaml:"min_backoff"`
	MaxBackoff  time.Duration `yaml:"max_backoff"`
}

// Config of the daemon.
type Config struct {
	Runtimes  []registry.Runtime `yaml:"runtimes"`
	RuntimeCA string             `yaml:"runtime_ca"`
	// Hosts are the pawaanpu-hostd with the events of the virtual machines.
	Hosts []Host `yaml:"hosts"`
	// Certificate of this client. To receive the events of all the
	// workspaces it must be an administrator of the runtime, and to receive those
	// of all the machines it needs the action events on the hosts.
	Cert     string `yaml:"cert"`
	Key      string `yaml:"key"`
	StateDir string `yaml:"state_dir"`
	Status   string `yaml:"status"`
	Sinks    []Sink `yaml:"sinks"`
}

// Builder creates a sink.
type Builder func(*Sink) (events.Sink, error)

// Builders are those without other dependencies.
var Builders = map[string]Builder{
	"webhook": func(s *Sink) (events.Sink, error) { return httpSink(s, events.NewWebhook) },
	"otlp":    func(s *Sink) (events.Sink, error) { return httpSink(s, events.NewOTLP) },
}

func httpSink(s *Sink, f func(events.HTTPOptions) (events.Sink, error)) (events.Sink, error) {
	t, err := s.TLS()
	if err != nil {
		return nil, err
	}
	o := events.HTTPOptions{URL: s.URL, TLS: t}
	if o.Token, err = Secret(s.TokenFile); err != nil {
		return nil, err
	}
	secret, err := Secret(s.SecretFile)
	if err != nil {
		return nil, err
	}
	o.Secret = []byte(secret)
	return f(o)
}

// Secret reads a credential.
func Secret(file string) (string, error) {
	if file == "" {
		return "", nil
	}
	data, err := os.ReadFile(file)
	return strings.TrimSpace(string(data)), err
}

// TLS returns the configuration of the sink, by default with the CAs of the
// system.
func (s *Sink) TLS() (*tls.Config, error) {
	if s.CA == "" && s.Cert == "" {
		return &tls.Config{MinVersion: tls.VersionTLS12}, nil
	}
	return ClientTLS(s.Cert, s.Key, s.CA)
}

// ClientTLS loads the optional CA and certificate of a client.
func ClientTLS(cert, key, ca string) (*tls.Config, error) {
	t := &tls.Config{MinVersion: tls.VersionTLS12}
	if ca != "" {
		pool, err := pki.LoadPool(ca)
		if err != nil {
			return nil, err
		}
		t.RootCAs = pool
	}
	if cert != "" {
		c, err := tls.LoadX509KeyPair(cert, key)
		if err != nil {
			return nil, err
		}
		t.Certificates = []tls.Certificate{c}
	}
	return t, nil
}

// TopicFor returns the topic of a message.
func (s *Sink) TopicFor(m *events.Message) string {
	return strings.NewReplacer("{runtime}", m.Runtime, "{type}", strings.TrimPrefix(m.Type, events.TypePrefix)).Replace(s.Topic)
}

var nameFormat = regexp.MustCompile(`^[a-z0-9_-]+$`)

// source keeps a client for a runtime, shared by its forwarders.
type source struct {
	rt     registry.Runtime
	cfg    *Config
	log    *slog.Logger
	mu     sync.Mutex
	client *pawaanpu.Client
}

func (s *source) get(ctx context.Context) (*pawaanpu.Client, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.client != nil {
		return s.client, nil
	}
	name := s.rt.Endpoint.ServerName
	if name == "" {
		name = s.rt.ID
	}
	t, err := pawaanpu.ClientTLS(s.cfg.Cert, s.cfg.Key, s.cfg.RuntimeCA, name)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	s.client, err = pawaanpu.Dial(ctx, s.rt.Endpoint.Client(), pawaanpu.Options{TLS: t, ClientName: "pawaanpu-events", Logger: s.log})
	return s.client, err
}

func (s *source) open(f *eventspb.EventFilter) events.Open {
	return func(ctx context.Context, after *eventspb.Cursor) (events.Stream, error) {
		c, err := s.get(ctx)
		if err != nil {
			return nil, err
		}
		return c.Events.Subscribe(ctx, f, after)
	}
}

// Daemon contains the forwarders.
type Daemon struct {
	forwarders map[string]*events.Forwarder // <runtime>/<sink> or hosts/<host>/<sink>
	sources    []*source
	hosts      []*host.Client
	sinks      []events.Sink
}

// New creates the forwarders.
func New(cfg Config, builders map[string]Builder, log *slog.Logger) (*Daemon, error) {
	if len(cfg.Runtimes)+len(cfg.Hosts) == 0 || len(cfg.Sinks) == 0 {
		return nil, errors.New("sinks, and runtimes or hosts, are mandatory")
	}
	if cfg.StateDir == "" {
		cfg.StateDir = "/var/lib/pawaanpu-events"
	}
	d := &Daemon{forwarders: map[string]*events.Forwarder{}}
	fail := func(err error) (*Daemon, error) { d.close(); return nil, err }
	// add creates the forwarders of a source to all the sinks.
	add := func(name, prefix, uri string, open func(*eventspb.EventFilter) events.Open) error {
		for i := range cfg.Sinks {
			s := &cfg.Sinks[i]
			id := prefix + name + "/" + s.Name
			if !nameFormat.MatchString(s.Name) || d.forwarders[id] != nil {
				return fmt.Errorf("sink %q: the name is not valid or duplicated", s.Name)
			}
			build := builders[s.Type]
			if build == nil {
				return fmt.Errorf("sink %s: unknown type %q", s.Name, s.Type)
			}
			f := &eventspb.EventFilter{Types: s.Types}
			if s.MinSeverity != "" {
				v, ok := eventspb.Severity_value["SEVERITY_"+strings.ToUpper(s.MinSeverity)]
				if !ok {
					return fmt.Errorf("sink %s: unknown severity %q", s.Name, s.MinSeverity)
				}
				f.MinSeverity = eventspb.Severity(v)
			}
			sink, err := build(s)
			if err != nil {
				return fmt.Errorf("sink %s: %w", s.Name, err)
			}
			d.sinks = append(d.sinks, sink)
			fw, err := events.NewForwarder(open(f), sink, events.Options{Runtime: name, Source: uri + name, Queue: s.Queue, MaxAttempts: s.MaxAttempts,
				MinBackoff: s.MinBackoff, MaxBackoff: s.MaxBackoff, Log: log.With("sink", s.Name),
				Cursor: filepath.Join(cfg.StateDir, prefix+name, s.Name+".json")})
			if err != nil {
				return err
			}
			d.forwarders[id] = fw
		}
		return nil
	}
	for _, rt := range cfg.Runtimes {
		if err := rt.Validate(); err != nil {
			return fail(err)
		}
		src := &source{rt: rt, cfg: &cfg, log: log}
		d.sources = append(d.sources, src)
		if err := add(rt.ID, "", "pawaanpu://runtimes/", src.open); err != nil {
			return fail(err)
		}
	}
	for _, h := range cfg.Hosts {
		c, err := h.client(&cfg)
		if err != nil {
			return fail(fmt.Errorf("host %q: %w", h.Name, err))
		}
		d.hosts = append(d.hosts, c)
		if err := add(h.Name, "hosts/", "pawaanpu://hosts/", hostEvents(c)); err != nil {
			return fail(err)
		}
	}
	return d, nil
}

// Stats returns the state of every forwarder.
func (d *Daemon) Stats() map[string]events.Stats {
	ans := map[string]events.Stats{}
	for id, f := range d.forwarders {
		ans[id] = f.Stats()
	}
	return ans
}

// Run forwards the events until the end of the context.
func (d *Daemon) Run(ctx context.Context) {
	var wg sync.WaitGroup
	for _, f := range d.forwarders {
		wg.Add(1)
		go func() { defer wg.Done(); f.Run(ctx) }()
	}
	wg.Wait()
	d.close()
}

func (d *Daemon) close() {
	for _, s := range d.sinks {
		s.Close()
	}
	for _, h := range d.hosts {
		h.Close()
	}
	for _, s := range d.sources {
		if s.client != nil {
			s.client.Close()
		}
	}
}

// Run returns the main function of the daemon with the builders.
func Run(builders map[string]Builder) func(ctx context.Context, file string, log *slog.Logger) error {
	return func(ctx context.Context, file string, log *slog.Logger) error {
		cfg := Config{Status: "127.0.0.1:9467"}
		if err := cmdutil.LoadYAML(file, &cfg); err != nil {
			return err
		}
		d, err := New(cfg, builders, log)
		if err != nil {
			return err
		}
		_, stop, err := cmdutil.Status(cfg.Status, func() interface{} { return d.Stats() })
		if err != nil {
			d.close()
			return err
		}
		defer stop()
		d.Run(ctx)
		return nil
	}
}
