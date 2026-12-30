/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package config

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/MottainaiCI/mottainai-pawaanpu/internal/hooks"
)

// HooksConfig are the scripts executed by the daemon, one at a time.
type HooksConfig struct {
	Timeout time.Duration `mapstructure:"timeout" yaml:"timeout"`
	// Start is executed at every start, before the listeners.
	Start []HookConfig `mapstructure:"start" yaml:"start"`
	// Stop is executed at the end, when the executions are terminated.
	Stop []HookConfig `mapstructure:"stop" yaml:"stop"`
}

// HookConfig is a script.
type HookConfig struct {
	Path string `mapstructure:"path" yaml:"path"`
	// Timeout replaces that of all the scripts.
	Timeout time.Duration `mapstructure:"timeout" yaml:"timeout,omitempty"`
	// OnError is fail, the default, or continue. Only for the start.
	OnError string `mapstructure:"on_error" yaml:"on_error,omitempty"`
}

func (h *HooksConfig) validate(bad func(string, ...interface{})) {
	if h.Timeout <= 0 {
		bad("hooks.timeout must be greater than zero")
	}
	for _, l := range []struct {
		name string
		list []HookConfig
	}{{"start", h.Start}, {"stop", h.Stop}} {
		for i, s := range l.list {
			key := fmt.Sprintf("hooks.%s[%d]", l.name, i)
			if err := hooks.Check(s.Path); err != nil {
				bad("%s.path: %w", key, err)
			}
			if s.Timeout < 0 {
				bad("%s: invalid timeout", key)
			}
			switch {
			case l.name == "stop" && s.OnError != "":
				bad("%s: on_error is available only for the start", key)
			case s.OnError != "" && s.OnError != "fail" && s.OnError != "continue":
				bad("%s: invalid on_error %q: use fail or continue", key, s.OnError)
			}
		}
	}
}

// Networks returns the names of the network namespaces used by the profiles.
func (c *Config) Networks() []string {
	names := map[string]bool{}
	for _, p := range c.Profiles() {
		if n, ok := strings.CutPrefix(p.Network, "netns:"); ok {
			names[n] = true
		}
	}
	return slices.Sorted(maps.Keys(names))
}
