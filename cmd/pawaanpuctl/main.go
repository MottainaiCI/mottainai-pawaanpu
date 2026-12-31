/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/MottainaiCI/mottainai-pawaanpu/internal/version"
	pawaanpu "github.com/MottainaiCI/mottainai-pawaanpu/pkg/client"

	"github.com/spf13/cobra"
)

const (
	cliName = `Mottainai Pawaanpu - Command line client
Copyright © 2026 Mottainai

`
	envPrefix = "PAWAANPU_"
)

// exitError is the exit code of the remote process.
type exitError int

func (e exitError) Error() string { return fmt.Sprintf("exit code %d", int(e)) }

// options of the connection.
type options struct {
	endpoint, ports           string
	cert, key, ca, serverName string
	host, guest               string
	profile, profilesFile     string
	remotesFile               string
	timeout                   time.Duration
	json, debug               bool
}

func env(name, def string) string {
	if v := os.Getenv(envPrefix + name); v != "" {
		return v
	}
	return def
}

func (o *options) client() pawaanpu.Options {
	co := pawaanpu.Options{ClientName: "pawaanpuctl/" + version.Version, Timeout: o.timeout}
	if o.debug {
		co.Logger = slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelDebug}))
	}
	return co
}

func (o *options) dial(ctx context.Context) (*pawaanpu.Client, error) {
	if o.guest != "" {
		return o.dialGuest(ctx)
	}
	e, useTLS, err := pawaanpu.ParseEndpoint(o.endpoint, o.ports)
	if err != nil {
		return nil, err
	}
	co := o.client()
	if useTLS {
		if o.cert == "" || o.key == "" || o.ca == "" {
			return nil, errors.New("the options --cert, --key and --ca are mandatory with vsock, tcp and unix-tls")
		}
		if co.TLS, err = pawaanpu.ClientTLS(o.cert, o.key, o.ca, o.serverName); err != nil {
			return nil, err
		}
	}
	return pawaanpu.Dial(ctx, e, co)
}

// run connects a client for the duration of a command.
func (o *options) run(f func(ctx context.Context, c *pawaanpu.Client, args []string) error) func(*cobra.Command, []string) error {
	return func(cmd *cobra.Command, args []string) error {
		c, err := o.dial(cmd.Context())
		if err != nil {
			return err
		}
		defer c.Close()
		return f(cmd.Context(), c, args)
	}
}

func newRootCommand() *cobra.Command { return newRootCommandWith(&options{}) }

func newRootCommandWith(o *options) *cobra.Command {
	rootCmd := &cobra.Command{
		Use:   "pawaanpuctl",
		Short: cliName,
		Version: fmt.Sprintf("%s-g%s %s %s", version.Version, version.BuildCommit,
			version.BuildTime, version.BuildGoVersion),
		SilenceUsage:  true,
		SilenceErrors: true,
		PersistentPreRunE: func(cmd *cobra.Command, _ []string) error {
			return o.useProfile(cmd)
		},
	}
	f := rootCmd.PersistentFlags()
	f.StringVarP(&o.endpoint, "endpoint", "e", env("ENDPOINT", "unix"),
		"vsock:<cid>, tcp:<host>, unix:<directory> or unix-tls:<directory> (env "+envPrefix+"ENDPOINT)")
	f.StringVar(&o.ports, "ports", env("PORTS", ""), "ports <control>,<data>,<events> (env "+envPrefix+"PORTS)")
	f.StringVar(&o.cert, "cert", env("CERT", ""), "certificate of the client (env "+envPrefix+"CERT)")
	f.StringVar(&o.key, "key", env("KEY", ""), "key of the client (env "+envPrefix+"KEY)")
	f.StringVar(&o.ca, "ca", env("CA", ""), "CA of the runtime (env "+envPrefix+"CA)")
	f.StringVar(&o.serverName, "server-name", env("SERVER_NAME", ""), "name on the certificate of the runtime (env "+envPrefix+"SERVER_NAME)")
	f.StringVar(&o.host, "host", env("HOST", ""), "management address of pawaanpu-hostd, <name>:<port> (env "+envPrefix+"HOST)")
	f.StringVar(&o.guest, "guest", env("GUEST", ""), "machine created with guest create, in place of --endpoint (env "+envPrefix+"GUEST)")
	f.StringVarP(&o.profile, "profile", "p", env("PROFILE", ""), "connection saved with profile create (env "+envPrefix+"PROFILE)")
	f.StringVar(&o.profilesFile, "profiles-file", env("PROFILES_FILE", ""),
		"file of the profiles (env "+envPrefix+"PROFILES_FILE, default ~/"+profilesPath+")")
	f.StringVar(&o.remotesFile, "remotes-file", env("REMOTES_FILE", ""),
		"file of the servers of images (env "+envPrefix+"REMOTES_FILE, default ~/"+remotesPath+")")
	_ = rootCmd.RegisterFlagCompletionFunc("profile", o.completeProfiles)
	f.DurationVar(&o.timeout, "timeout", 30*time.Second, "timeout of the control operations")
	f.BoolVar(&o.json, "json", false, "JSON output, where available")
	f.BoolVar(&o.debug, "debug", false, "log of the client on stderr")
	rootCmd.AddCommand(o.runtimeCommands()...)
	rootCmd.AddCommand(o.workspaceCommand(), o.secretCommand(), newPkiCommand(), o.guestCommand(), o.profileCommand(), o.remoteCommand(), o.imageCommand(), o.isolationCommand(), o.tuiCommand())
	rootCmd.AddCommand(o.executionCommands()...)
	rootCmd.AddCommand(o.transferCommands()...)
	return rootCmd
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	err := newRootCommand().ExecuteContext(ctx)
	stop()
	var code exitError
	if errors.As(err, &code) {
		os.Exit(int(code))
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "ERROR:", err)
		os.Exit(1)
	}
}
