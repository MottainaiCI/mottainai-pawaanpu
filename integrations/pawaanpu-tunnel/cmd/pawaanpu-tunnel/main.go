/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"

	"github.com/MottainaiCI/mottainai-pawaanpu/integrations/pawaanpu-tunnel/tunnel"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/cmdutil"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/version"

	"github.com/spf13/cobra"
)

// parseTarget reads unix:<directory> or tcp:<host>[:<control>,<data>,<events>].
func parseTarget(s string) (t tunnel.Target, err error) {
	kind, address, _ := strings.Cut(s, ":")
	switch kind {
	case "unix":
		if t.Directory = address; !strings.HasPrefix(address, "/") {
			err = errors.New("the directory of the sockets must be absolute")
		}
		return
	case "tcp":
		t.Ports = [3]uint16{8443, 8444, 8445}
		i := strings.LastIndexByte(address, ':')
		if i < 0 || strings.HasSuffix(address, "]") {
			t.Host = strings.Trim(address, "[]")
			break
		}
		t.Host = strings.Trim(address[:i], "[]")
		ports := strings.Split(address[i+1:], ",")
		if len(ports) != 3 {
			return t, fmt.Errorf("invalid ports on %q", s)
		}
		for n, p := range ports {
			v, err := strconv.ParseUint(p, 10, 16)
			if err != nil || v == 0 {
				return t, fmt.Errorf("invalid port %q", p)
			}
			t.Ports[n] = uint16(v)
		}
	}
	if t.Host == "" {
		err = fmt.Errorf("invalid runtime %q: use unix:<directory> or tcp:<host>[:<control>,<data>,<events>]", s)
	}
	return
}

func newCommand() *cobra.Command {
	var confDir, knownHosts, logFile string
	var debug bool
	root := &cobra.Command{Use: "pawaanpu-tunnel", SilenceUsage: true,
		Short:   "Mottainai Pawaanpu - tunnels over SSH for the runtimes",
		Version: fmt.Sprintf("%s-g%s %s %s", version.Version, version.BuildCommit, version.BuildTime, version.BuildGoVersion)}
	f := root.PersistentFlags()
	f.StringVar(&confDir, "remotes-confdir", "", "directory of the config.yml with the SSH remotes, in the format of ssh-compose (env SSHC_CONF)")
	f.StringVar(&knownHosts, "known-hosts", "", "known_hosts file for the hosts without host_keys (default that of the remote or ~/.ssh/known_hosts)")
	f.BoolVar(&debug, "debug", false, "debug messages")
	f.StringVar(&logFile, "log-file", "", "file of the logs, opened again on SIGHUP (default standard error)")
	setup := func(args []string, runtime string) (*tunnel.Remote, tunnel.Target, tunnel.Options, error) {
		var o tunnel.Options
		out, err := cmdutil.LogOutput(logFile)
		if err != nil {
			return nil, tunnel.Target{}, o, err
		}
		o.Log = cmdutil.NewLogger(out, debug)
		t, err := parseTarget(runtime)
		if err != nil {
			return nil, t, o, err
		}
		r, err := tunnel.LoadRemote(confDir, strings.Join(args, ""), os.Getenv("PAWAANPU_SSHC_KEY"), knownHosts)
		return r, t, o, err
	}
	// NOTE: A variable for each command: the last default defined would replace
	// that of the other.
	var published, remote string
	reverse := &cobra.Command{Use: "reverse [remote]", Args: cobra.MaximumNArgs(1),
		Short: "Publish the local runtime on a pawaanpu-relay",
		RunE: func(cmd *cobra.Command, args []string) error {
			r, t, o, err := setup(args, published)
			if err == nil {
				tunnel.Reverse(cmd.Context(), r, t, o)
			}
			return err
		}}
	reverse.Flags().StringVar(&published, "runtime", "tcp:127.0.0.1", "runtime to publish, only with TLS")
	var dir string
	fwd := &cobra.Command{Use: "forward [remote]", Args: cobra.MaximumNArgs(1),
		Short: "Create the local sockets of a runtime reachable from a SSH remote",
		Long: `Create the local sockets of a runtime reachable from a SSH remote, to use with

  pawaanpuctl -e unix:<directory> shell       (sockets of the remote without TLS)
  pawaanpuctl -e unix-tls:<directory> shell   (TCP or sockets with TLS)`,
		RunE: func(cmd *cobra.Command, args []string) error {
			if dir == "" {
				return errors.New("the option --dir is mandatory")
			}
			r, t, o, err := setup(args, remote)
			if err != nil {
				return err
			}
			return tunnel.Forward(cmd.Context(), r, t, dir, o)
		}}
	fwd.Flags().StringVar(&remote, "runtime", "unix:/run/mottainai-pawaanpu", "address of the runtime from the remote")
	fwd.Flags().StringVarP(&dir, "dir", "d", "", "local directory for the sockets, created by the command")
	root.AddCommand(reverse, fwd)
	return root
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if newCommand().ExecuteContext(ctx) != nil {
		os.Exit(1)
	}
}
