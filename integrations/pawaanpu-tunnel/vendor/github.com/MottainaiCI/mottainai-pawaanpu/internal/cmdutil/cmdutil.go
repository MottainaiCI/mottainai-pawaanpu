/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

// Package cmdutil contains what is common to the commands of the external
// integrations.
package cmdutil

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/MottainaiCI/mottainai-pawaanpu/internal/logfile"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/version"

	"github.com/spf13/cobra"
	"gopkg.in/yaml.v3"
)

// LoadYAML reads a file. The unknown keys are errors: a wrong option must not
// be silently ignored.
func LoadYAML(file string, dst interface{}) error {
	data, err := os.ReadFile(file)
	if err != nil {
		return err
	}
	d := yaml.NewDecoder(bytes.NewReader(data))
	d.KnownFields(true)
	if err := d.Decode(dst); err != nil && !errors.Is(err, io.EOF) {
		return fmt.Errorf("invalid configuration %s: %w", file, err)
	}
	return nil
}

// RunFunc is a command with a configuration file.
type RunFunc func(ctx context.Context, file string, log *slog.Logger) error

// Command is another operation of a daemon, with the same options.
type Command struct {
	Use, Short string
	Run        RunFunc
}

// Daemon is the command line of a daemon with a configuration file.
func Daemon(name, short, file string, run RunFunc, commands ...Command) {
	logfile.HandleHangup()
	debug, logFile := false, ""
	execute := func(run RunFunc) func(*cobra.Command, []string) error {
		return func(cmd *cobra.Command, _ []string) error {
			out, err := LogOutput(logFile)
			if err != nil {
				return err
			}
			return run(cmd.Context(), file, NewLogger(out, debug))
		}
	}
	cmd := &cobra.Command{Use: name, Short: "Mottainai Pawaanpu - " + short, Args: cobra.NoArgs,
		SilenceUsage: true,
		Version:      fmt.Sprintf("%s-g%s %s %s", version.Version, version.BuildCommit, version.BuildTime, version.BuildGoVersion),
		RunE:         execute(run)}
	for _, c := range commands {
		cmd.AddCommand(&cobra.Command{Use: c.Use, Short: c.Short, Args: cobra.NoArgs, RunE: execute(c.Run)})
	}
	cmd.PersistentFlags().StringVarP(&file, "config", "c", file, "configuration file")
	cmd.PersistentFlags().BoolVar(&debug, "debug", false, "debug messages")
	cmd.PersistentFlags().StringVar(&logFile, "log-file", "", "file of the logs, opened again on SIGHUP (default standard error)")
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if cmd.ExecuteContext(ctx) != nil {
		os.Exit(1)
	}
}

// LogOutput opens the log file. Without a path it returns the stderr: the
// stdout could be used by a protocol.
func LogOutput(path string) (io.Writer, error) {
	logfile.HandleHangup()
	if path == "" {
		return os.Stderr, nil
	}
	return logfile.Open(path, 0640)
}

// NewLogger writes JSON on out.
func NewLogger(out io.Writer, debug bool) *slog.Logger {
	level := slog.LevelInfo
	if debug {
		level = slog.LevelDebug
	}
	return slog.New(slog.NewJSONHandler(out, &slog.HandlerOptions{Level: level}))
}

// Status serves the state of a component as JSON on /status. It has no
// authentication, so only the local addresses are admitted. An empty address
// disables it.
func Status(address string, state func() interface{}) (addr string, stop func(), err error) {
	if address == "" {
		return "", func() {}, nil
	}
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return "", nil, fmt.Errorf("invalid status address %q", address)
	}
	if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
		return "", nil, fmt.Errorf("the status address %q must be a local IP", address)
	}
	l, err := net.Listen("tcp", address)
	if err != nil {
		return "", nil, err
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /status", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(state())
	})
	s := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second, WriteTimeout: 10 * time.Second}
	go s.Serve(l)
	return l.Addr().String(), func() { s.Close() }, nil
}
