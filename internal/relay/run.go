/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package relay

import (
	"context"
	"log/slog"

	"github.com/MottainaiCI/mottainai-pawaanpu/internal/cmdutil"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/forward"
	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/integration/registry"
)

// Run executes the relay until the end of the context.
func Run(ctx context.Context, file string, log *slog.Logger) error {
	cfg := Config{Status: "127.0.0.1:9466"}
	if err := cmdutil.LoadYAML(file, &cfg); err != nil {
		return err
	}
	cfg.Public.Defaults()
	r, err := Start(cfg, log)
	if err != nil {
		return err
	}
	defer r.Close()
	_, stop, err := cmdutil.Status(cfg.Status, func() interface{} {
		return map[string]interface{}{"runtimes": r.Runtimes(), "planes": r.public.Stats()}
	})
	if err != nil {
		return err
	}
	defer stop()
	log.Info("relay started", "ssh", r.SSHAddress(), "planes", r.public.Stats())
	return Announce(ctx, cfg.Announce, r.public, log, func() []registry.Runtime {
		ans := []registry.Runtime{}
		for _, s := range r.Runtimes() {
			if s.Connected {
				ans = append(ans, registry.Runtime{ID: s.ID, Labels: s.Labels})
			}
		}
		return ans
	})
}

// Announce registers the runtimes on a gateway, with the public address of the
// forwarder, and waits the end of the context.
func Announce(ctx context.Context, cfg registry.AnnounceConfig, public *forward.Server, log *slog.Logger,
	list func() []registry.Runtime) error {
	if cfg.URL == "" {
		<-ctx.Done()
		return nil
	}
	a, err := registry.NewAnnouncer(cfg, func() []registry.Runtime {
		ans := list()
		for i := range ans {
			ans[i].Endpoint = registry.Endpoint{Transport: "tcp", Host: cfg.Host, Ports: registry.Ports{
				Control: public.Port("control"), Data: public.Port("data"), Events: public.Port("events")}}
		}
		return ans
	}, log)
	if err != nil {
		return err
	}
	a.Run(ctx)
	return nil
}
