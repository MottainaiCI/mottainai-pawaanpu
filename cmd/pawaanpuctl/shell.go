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
	"strings"
	"time"

	pawaanpu "github.com/MottainaiCI/mottainai-pawaanpu/pkg/client"
	controlpb "github.com/MottainaiCI/mottainai-pawaanpu/pkg/protocol/v1/control"

	"github.com/spf13/cobra"
	"golang.org/x/term"
)

// defaultShell uses bash if the runtime has it.
const defaultShell = `command -v bash >/dev/null 2>&1 && exec bash -l; exec sh -l`

// shellCommand opens an interactive shell. It doesn't use SSH: the terminal is
// an execution of the runtime, with the same authorization, limits and audit.
func (o *options) shellCommand() *cobra.Command {
	var (
		shell, workdir, isolation string
		envs                      []string
	)
	cmd := &cobra.Command{
		Use:   "shell [workspace]",
		Short: "Open an interactive shell on the runtime",
		Long: `Open an interactive shell on the runtime, on a workspace or, without
arguments, on a temporary one removed at the end.

Ctrl-] leaves the shell running: it's possible to return to it with the
command attach. If the connection is lost the shell is terminated.`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			// Before the connection: a shell without a terminal would wait
			// forever for commands.
			if !term.IsTerminal(int(os.Stdin.Fd())) || !term.IsTerminal(int(os.Stdout.Fd())) {
				return errors.New("the command shell requires a terminal: use run -i for the scripts")
			}
			if isolation != "" && len(args) > 0 {
				return errors.New("--isolation can't be used with an existing workspace")
			}
			return o.run(func(ctx context.Context, c *pawaanpu.Client, args []string) (err error) {
				x := pawaanpu.ExecutionOptions{Name: "shell", Command: []string{"sh", "-c", defaultShell},
					Env: map[string]string{}, WorkingDir: workdir, Stdin: true, TTY: true,
					// The session ends with this client, see run.
					SessionPolicy: controlpb.SessionPolicy_SESSION_POLICY_KEEP}
				if shell != "" {
					x.Command = strings.Fields(shell)
				}
				for _, name := range []string{"TERM", "COLORTERM", "LANG"} {
					if v := os.Getenv(name); v != "" {
						x.Env[name] = v
					}
				}
				for _, e := range envs {
					k, v, ok := strings.Cut(e, "=")
					if !ok {
						v = os.Getenv(k)
					}
					x.Env[k] = v
				}
				if cols, rows, err := term.GetSize(int(os.Stdin.Fd())); err == nil {
					x.Rows, x.Cols = uint32(rows), uint32(cols)
				}
				left := false
				if len(args) > 0 {
					x.WorkspaceID = args[0]
				} else {
					w, err := c.Workspaces.Create(ctx, pawaanpu.WorkspaceOptions{Name: "shell", Isolation: isolation})
					if err != nil {
						return err
					}
					x.WorkspaceID = w.ID
					defer func() {
						if left {
							fmt.Fprintln(os.Stderr, "workspace not removed:", w.ID)
							return
						}
						cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
						defer cancel()
						if derr := c.Workspaces.Destroy(cctx, w.ID, true); derr != nil {
							fmt.Fprintln(os.Stderr, "WARNING:", derr)
						}
					}()
				}
				e, err := c.Execution.Start(ctx, x)
				if err != nil {
					return err
				}
				err = attach(ctx, c, e, true, false, true)
				if errors.Is(err, errDetached) {
					left = true
					fmt.Fprintf(os.Stderr, "\r\nshell left running, to return: pawaanpuctl attach %s\r\n", e.ID)
					return nil
				}
				if err != nil {
					return err
				}
				return result(c.Execution.Wait(ctx, e.ID))
			})(cmd, args)
		},
	}
	f := cmd.Flags()
	f.StringVar(&isolation, "isolation", "", "isolation profile of the temporary workspace")
	f.StringVar(&shell, "shell", "", "command to execute (default: bash or sh, as login shell)")
	f.StringVarP(&workdir, "workdir", "C", "", "working directory, relative to the workspace")
	f.StringArrayVar(&envs, "env", nil, "variable NAME=value, or NAME for the local value")
	return cmd
}
