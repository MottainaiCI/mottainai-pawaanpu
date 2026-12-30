/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package core

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/MottainaiCI/mottainai-pawaanpu/internal/config"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/hooks"

	"github.com/sirupsen/logrus"
)

// runHooks executes the scripts of an action, start or stop. An error of the
// start interrupts it, unless the script permits to continue.
func (r *Runtime) runHooks(ctx context.Context, action string, list []config.HookConfig) error {
	c := r.Config
	for _, h := range list {
		timeout := h.Timeout
		if timeout == 0 {
			timeout = c.Hooks.Timeout
		}
		begin := time.Now()
		out, err := hooks.Run(ctx, timeout, hooks.Environment("PAWAANPU_ACTION="+action, "PAWAANPU_CONFIG="+c.File,
			"PAWAANPU_STATE_DIR="+c.Agent.StateDir, "PAWAANPU_RUNTIME_DIR="+c.Agent.RuntimeDir,
			"PAWAANPU_NETWORKS="+strings.Join(c.Networks(), " ")), h.Path, action)
		log := r.Log.WithFields(logrus.Fields{"hook": h.Path, "action": action, "duration": time.Since(begin).Round(time.Millisecond).String()})
		if out != "" {
			log = log.WithField("output", out)
		}
		if err == nil {
			log.Info("hook executed")
			continue
		}
		log.WithError(err).Error("hook failed")
		if action == "start" && (h.OnError != "continue" || ctx.Err() != nil) {
			return fmt.Errorf("hook %s: %w", h.Path, err)
		}
	}
	return nil
}

// stopHooks executes the hooks of the stop, if those of the start were
// completed. Their errors don't prevent the end of the daemon.
func (r *Runtime) stopHooks() {
	if r.hooked {
		r.hooked = false
		_ = r.runHooks(context.Background(), "stop", r.Config.Hooks.Stop)
	}
}
