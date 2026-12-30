/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"github.com/MottainaiCI/mottainai-pawaanpu/internal/agent"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/config"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/logfile"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/version"

	"github.com/spf13/cobra"
)

const daemonName = `Mottainai Pawaanpu - Remote execution runtime
Copyright © 2026 Mottainai

`

// load reads the configuration. The default file is optional, to permit a
// configuration only with the environment.
func load(cfg *config.Config, file string) error {
	if file == config.DefaultConfFile {
		if _, err := os.Stat(file); os.IsNotExist(err) {
			file = ""
		}
	}
	return cfg.Load(file)
}

func newDaemonCommand(cfg *config.Config, file *string) *cobra.Command {
	return &cobra.Command{
		Use:   "daemon",
		Short: "Start the daemon",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			logfile.HandleHangup()
			if err := load(cfg, *file); err != nil {
				return err
			}
			var out io.Writer = os.Stdout
			if cfg.Logging.File != "" {
				f, err := logfile.Open(cfg.Logging.File, 0640)
				if err != nil {
					return err
				}
				defer f.Close()
				out = f
			}
			ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
			defer stop()
			a, err := agent.New(ctx, cfg, out)
			if err != nil && ctx.Err() != nil {
				return nil // Stopped during the hooks: it's on the log.
			}
			if err != nil {
				return err
			}
			return a.Run(ctx)
		},
	}
}

func newPrintCommand(cfg *config.Config, file *string) *cobra.Command {
	return &cobra.Command{
		Use:   "print",
		Short: "Validate and show the configuration in use",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := load(cfg, *file); err != nil {
				return err
			}
			data, err := cfg.YAML()
			if err == nil {
				_, err = cmd.OutOrStdout().Write(data)
			}
			return err
		},
	}
}

func main() {
	cfg, file := config.New(nil), config.DefaultConfFile
	if f := os.Getenv(config.EnvPrefix + "_CONFIG"); f != "" {
		file = f
	}
	rootCmd := &cobra.Command{
		Use:   "mottainai-pawaanpu",
		Short: daemonName,
		Version: fmt.Sprintf("%s-g%s %s %s", version.Version, version.BuildCommit,
			version.BuildTime, version.BuildGoVersion),
		SilenceUsage: true,
	}
	rootCmd.PersistentFlags().StringVarP(&file, "config", "c", file, "Mottainai Pawaanpu configuration file")
	rootCmd.AddCommand(newDaemonCommand(cfg, &file), newPrintCommand(cfg, &file), newProvisionCommand())
	if err := rootCmd.Execute(); err != nil {
		os.Exit(1)
	}
}
