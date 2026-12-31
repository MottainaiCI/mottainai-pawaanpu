/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package main

import (
	"context"
	"errors"
	"maps"
	"os"
	"os/exec"
	"slices"
	"strings"
	"time"

	"github.com/MottainaiCI/mottainai-pawaanpu/cmd/pawaanpuctl/tui"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/version"
	pawaanpu "github.com/MottainaiCI/mottainai-pawaanpu/pkg/client"
	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/integration/host"

	tea "charm.land/bubbletea/v2"
	"github.com/spf13/cobra"
	"golang.org/x/term"
)

// currentProfile is the connection of the options and of the env variables. Its name
// isn't valid for a saved profile.
const currentProfile = "(current)"

// tuiBackend opens the connections of the TUI with the code of the other commands.
type tuiBackend struct {
	o *options
	// current is nil without a connection in the options.
	current *tui.Profile
}

func (b *tuiBackend) Profiles() ([]tui.Profile, error) {
	l, file, err := b.o.loadProfiles()
	if err != nil {
		return nil, err
	}
	var ans []tui.Profile
	if b.current != nil {
		ans = append(ans, *b.current)
	}
	for _, name := range slices.Sorted(maps.Keys(l.Profiles)) {
		p := l.Profiles[name]
		if err := p.resolve(file); err != nil {
			return nil, err
		}
		ans = append(ans, tui.Profile{Name: name, Endpoint: p.Endpoint, Ports: p.Ports, Host: p.Host, Guest: p.Guest,
			Cert: p.Cert, Key: p.Key, CA: p.CA, ServerName: p.ServerName})
	}
	return ans, nil
}

// options returns those of a profile, without the values of the environment.
func (b *tuiBackend) options(p tui.Profile) *options {
	return &options{endpoint: p.Endpoint, ports: p.Ports, cert: p.Cert, key: p.Key, ca: p.CA, serverName: p.ServerName,
		host: p.Host, timeout: b.o.timeout}
}

func (b *tuiBackend) Host(p tui.Profile) (*host.Client, error) { return b.options(p).manage() }

func (b *tuiBackend) Dial(ctx context.Context, p tui.Profile) (*pawaanpu.Client, error) {
	return b.options(p).dial(ctx)
}

func (b *tuiBackend) DialGuest(ctx context.Context, h *host.Client, g *host.Guest) (*pawaanpu.Client, error) {
	return b.o.dialRuntime(ctx, h, g)
}

func (b *tuiBackend) Command(p tui.Profile, guest string, args ...string) *exec.Cmd {
	self, err := os.Executable()
	if err != nil {
		self = os.Args[0]
	}
	l := []string{"--timeout=" + b.o.timeout.String()}
	for _, f := range []struct{ name, value string }{{"endpoint", p.Endpoint}, {"ports", p.Ports}, {"cert", p.Cert},
		{"key", p.Key}, {"ca", p.CA}, {"server-name", p.ServerName}, {"host", p.Host}, {"guest", guest}} {
		if f.value != "" {
			l = append(l, "--"+f.name+"="+f.value)
		}
	}
	c := exec.Command(self, append(l, args...)...)
	for _, v := range os.Environ() { // The connection is only that of the options.
		if !strings.HasPrefix(v, envPrefix) {
			c.Env = append(c.Env, v)
		}
	}
	return c
}

// tuiCurrent returns the connection of the options and of the env variables.
func (o *options) tuiCurrent(cmd *cobra.Command) *tui.Profile {
	if o.profile != "" {
		return nil
	}
	defined := cmd.Flags().Changed("endpoint") || os.Getenv(envPrefix+"ENDPOINT") != ""
	if !defined && o.host == "" {
		return nil
	}
	p := &tui.Profile{Name: currentProfile, Host: o.host, Guest: o.guest, Ports: o.ports, Cert: o.cert, Key: o.key,
		CA: o.ca, ServerName: o.serverName}
	if defined {
		p.Endpoint = o.endpoint
	}
	return p
}

func (o *options) tuiCommand() *cobra.Command {
	var refresh time.Duration
	var readOnly bool
	cmd := &cobra.Command{
		Use:   "tui",
		Short: "Browse profiles, guests, workspaces and executions from an interactive terminal",
		Long: `Browse and control the runtimes from an interactive terminal.

It starts from the saved profiles. Enter opens the selected one: the guests
of a profile with a host, otherwise the workspaces of its runtime. From a
guest it opens its workspaces, then their executions and their logs. Esc
returns to the previous view, ? shows all the keys.

The connection of the options or of the environment variables, if defined, is
the profile (current). With --profile that profile is opened immediately.`,
		Example: `$> pawaanpuctl tui
$> pawaanpuctl -p build1 tui --readonly`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if !term.IsTerminal(int(os.Stdin.Fd())) || !term.IsTerminal(int(os.Stdout.Fd())) {
				return errors.New("the command tui requires a terminal")
			}
			if refresh != 0 && refresh < time.Second {
				return errors.New("--refresh must be at least 1s, or 0 to disable it")
			}
			app := tui.New(&tui.Env{Backend: &tuiBackend{o: o, current: o.tuiCurrent(cmd)}, ReadOnly: readOnly},
				tui.Options{Refresh: refresh, Profile: o.profile, Version: version.Version})
			_, err := tea.NewProgram(app, tea.WithContext(cmd.Context())).Run()
			app.Close()
			if cmd.Context().Err() != nil { // Terminated by a signal.
				return nil
			}
			return err
		},
	}
	cmd.Flags().DurationVar(&refresh, "refresh", 5*time.Second, "interval of the automatic refresh, 0 disables it")
	cmd.Flags().BoolVar(&readOnly, "readonly", false, "disable shells and actions that change something")
	return cmd
}
