/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package hostd

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"time"

	"github.com/MottainaiCI/mottainai-pawaanpu/internal/cmdutil"
	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/integration/host"
	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/vm"
)

// retryImages is the time between the attempts of the images failed.
var retryImages = 5 * time.Minute

// image is that of a flavor. The machines are created only when it's ready:
// who asks for them never waits for a download.
type image struct {
	state string
	qemu  vm.QEMU // With the path of the image, only if ready.
}

// resolveImage downloads and prepares the image of a flavor.
func (c *Config) resolveImage(ctx context.Context, name string, log *slog.Logger) (vm.QEMU, error) {
	images := c.images()
	images.Log = func(s string) { log.Info(s, "flavor", name) }
	q, err := images.Resolve(ctx, *c.Flavors[name].QEMU)
	if err != nil {
		err = fmt.Errorf("flavor %s: %w", name, err)
	}
	return q, err
}

// prepareImages makes available the images: those already prepared now, the
// others in background, one at a time.
func (h *Host) prepareImages() {
	images, missing := h.cfg.images(), []string{}
	resolve := func(name string) bool {
		q, err := h.cfg.resolveImage(h.vms.ctx, name, h.log)
		if h.vms.ctx.Err() != nil {
			return true
		}
		i := &image{state: host.FlavorReady, qemu: q}
		if err != nil {
			i = &image{state: host.FlavorFailed}
			h.log.Error("image not available", "error", err, "retry", retryImages.String())
		}
		h.mu.Lock()
		h.images[name] = i
		h.mu.Unlock()
		return err == nil
	}
	for _, name := range slices.Sorted(maps.Keys(h.cfg.Flavors)) {
		if !images.Ready(h.cfg.Flavors[name].QEMU) || !resolve(name) {
			h.mu.Lock()
			h.images[name] = &image{state: host.FlavorPreparing}
			h.mu.Unlock()
			missing = append(missing, name)
		}
	}
	if len(missing) == 0 {
		return
	}
	h.vms.wg.Add(1)
	go func() {
		defer h.vms.wg.Done()
		for {
			missing = slices.DeleteFunc(missing, resolve)
			if len(missing) == 0 {
				return
			}
			select {
			case <-h.vms.ctx.Done():
				return
			case <-time.After(retryImages):
			}
		}
	}()
}

// Prepare downloads and prepares the images of all the flavors, i.e. before the
// start of the daemon.
func Prepare(ctx context.Context, file string, log *slog.Logger) error {
	cfg := Config{}
	if err := cmdutil.LoadYAML(file, &cfg); err != nil {
		return err
	}
	if err := cfg.validateFlavors(); err != nil {
		return err
	}
	var failed error
	for _, name := range slices.Sorted(maps.Keys(cfg.Flavors)) {
		q, err := cfg.resolveImage(ctx, name, log)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err == nil {
			log.Info("image ready", "flavor", name, "file", q.Image.Path)
		}
		failed = errors.Join(failed, err)
	}
	return failed
}
