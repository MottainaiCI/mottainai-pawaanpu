/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	pawaanpu "github.com/MottainaiCI/mottainai-pawaanpu/pkg/client"
	controlpb "github.com/MottainaiCI/mottainai-pawaanpu/pkg/protocol/v1/control"
	eventspb "github.com/MottainaiCI/mottainai-pawaanpu/pkg/protocol/v1/events"

	"github.com/spf13/cobra"
	"golang.org/x/term"
)

// detachKey is Ctrl-].
const detachKey = 0x1d

var errDetached = errors.New("detached")

func gap(g *eventspb.LogGap) {
	fmt.Fprintf(os.Stderr, "WARNING: output not available from offset %d to %d\n", g.FromOffset, g.ToOffset)
}

func result(e *pawaanpu.Execution, err error) error {
	if err != nil {
		return err
	}
	if e.State != controlpb.ExecutionState_EXECUTION_STATE_EXITED {
		fmt.Fprintf(os.Stderr, "execution %s: %s %s\n", e.ID, enum(e.State, "EXECUTION_STATE_"), safe(e.Message))
		return exitError(max(e.ExitCode, 1))
	}
	if e.ExitCode != 0 {
		return exitError(e.ExitCode)
	}
	return nil
}

// attach connects the terminal of the user to an execution.
func attach(ctx context.Context, c *pawaanpu.Client, e *pawaanpu.Execution, stdin, tail, cancel bool) error {
	t, err := c.Terminal.Attach(ctx, e.ID, pawaanpu.AttachOptions{TTY: e.Tty, Tail: tail, CancelOnDisconnect: cancel})
	if err != nil {
		return err
	}
	defer t.Close()
	var mu sync.Mutex // The sends can't be concurrent.
	raw := e.Tty && term.IsTerminal(int(os.Stdin.Fd()))
	if raw {
		old, err := term.MakeRaw(int(os.Stdin.Fd()))
		if err != nil {
			return err
		}
		defer term.Restore(int(os.Stdin.Fd()), old)
		resize := func() {
			if cols, rows, err := term.GetSize(int(os.Stdin.Fd())); err == nil {
				mu.Lock()
				_ = t.Resize(uint32(rows), uint32(cols))
				mu.Unlock()
			}
		}
		resize()
		winch := make(chan os.Signal, 1)
		signal.Notify(winch, syscall.SIGWINCH)
		defer signal.Stop(winch)
		stop := make(chan struct{})
		defer close(stop)
		go func() {
			for {
				select {
				case <-winch:
					resize()
				case <-stop:
					return
				}
			}
		}()
	}
	detached := make(chan error, 1)
	if stdin {
		go func() {
			buf := make([]byte, 32<<10)
			for {
				n, err := os.Stdin.Read(buf)
				data, detach := buf[:n], false
				if raw {
					if i := strings.IndexByte(string(data), detachKey); i >= 0 {
						data, detach = data[:i], true
					}
				}
				mu.Lock()
				if len(data) > 0 {
					if _, werr := t.Write(data); werr != nil {
						mu.Unlock()
						return
					}
				}
				if detach {
					detached <- errDetached
				}
				if err != nil && !e.Tty {
					_ = t.CloseStdin()
				}
				mu.Unlock()
				if err != nil || detach {
					return
				}
			}
		}()
	}
	output := make(chan error, 1)
	go func() {
		for {
			m, err := t.Recv()
			if err != nil || m.GetEnd() != nil {
				if errors.Is(err, io.EOF) {
					err = nil
				}
				output <- err
				return
			}
			if g := m.GetGap(); g != nil {
				gap(g)
			}
			if d := m.GetChunk(); d != nil {
				w := os.Stdout
				if d.Stream == eventspb.LogStream_LOG_STREAM_STDERR {
					w = os.Stderr
				}
				if _, err := w.Write(d.Data); err != nil {
					output <- err
					return
				}
			}
		}
	}()
	select {
	case err := <-output:
		return err
	case err := <-detached:
		// The output goroutine consumes the end of the stream.
		if derr := t.RequestDetach(); derr != nil {
			return derr
		}
		<-output
		return err
	}
}

func (o *options) executionCommands() []*cobra.Command {
	var (
		x                      pawaanpu.ExecutionOptions
		envs                   []string
		secretEnv, secretFiles map[string]string
		interactive, detach    bool
		uploadDir, isolation   string
	)
	run := &cobra.Command{
		Use:   "run <workspace> -- <command> [args...]",
		Short: "Execute a command; the exit code is that of the command",
		Long: `Execute a command; the exit code is that of the command.

With --workspace-from the workspace is created with the content of a local
directory and removed at the end: in this case the first argument is the
command. With a terminal use Ctrl-] to leave the command running.`,
		Args: cobra.MinimumNArgs(1),
		RunE: o.run(func(ctx context.Context, c *pawaanpu.Client, args []string) (err error) {
			if uploadDir == "" {
				if len(args) < 2 {
					return errors.New("missing command")
				}
				x.WorkspaceID, args = args[0], args[1:]
			} else if detach {
				return errors.New("--detach can't be used with --workspace-from")
			}
			if isolation != "" && uploadDir == "" {
				return errors.New("--isolation requires --workspace-from: the isolation of a workspace can't be changed")
			}
			x.Command, x.Env = args, map[string]string{}
			for _, e := range envs {
				k, v, ok := strings.Cut(e, "=")
				if !ok {
					v = os.Getenv(k)
				}
				x.Env[k] = v
			}
			x.Stdin = interactive || x.TTY
			if x.TTY {
				if cols, rows, err := term.GetSize(int(os.Stdin.Fd())); err == nil {
					x.Rows, x.Cols = uint32(rows), uint32(cols)
				}
				if _, ok := x.Env["TERM"]; !ok && os.Getenv("TERM") != "" {
					x.Env["TERM"] = os.Getenv("TERM")
				}
			}
			if detach || x.Stdin {
				// The session ends with this client. An attached execution
				// is cancelled if the client disappears without a detach.
				x.SessionPolicy = controlpb.SessionPolicy_SESSION_POLICY_KEEP
			}
			// The cleanup is done also if the command is interrupted.
			clean := func(f func(context.Context) error) {
				cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
				defer cancel()
				if cerr := f(cctx); cerr != nil && !pawaanpu.IsNotFound(cerr) {
					fmt.Fprintln(os.Stderr, "WARNING:", cerr)
				}
			}
			left := false
			if uploadDir != "" {
				w, err := c.Workspaces.Create(ctx, pawaanpu.WorkspaceOptions{Name: x.Name, Isolation: isolation})
				if err != nil {
					return err
				}
				x.WorkspaceID = w.ID
				defer clean(func(ctx context.Context) error {
					if left {
						fmt.Fprintln(os.Stderr, "workspace not removed:", w.ID)
						return nil
					}
					return c.Workspaces.Destroy(ctx, w.ID, true)
				})
				if err := c.Archives.Upload(ctx, w.ID, uploadDir, "."); err != nil {
					return err
				}
			}
			for _, s := range []struct {
				in  map[string]string
				out *map[string]string
			}{{secretEnv, &x.SecretEnv}, {secretFiles, &x.SecretFiles}} {
				*s.out = map[string]string{}
				for name, file := range s.in {
					value, err := readSecret(file)
					if err != nil {
						return err
					}
					sec, err := c.Secrets.Inject(ctx, name, value, 0)
					if err != nil {
						return err
					}
					(*s.out)[name] = sec.ID
					if !detach { // Otherwise it expires.
						defer clean(func(ctx context.Context) error {
							if left {
								return nil
							}
							return c.Secrets.Revoke(ctx, sec.ID)
						})
					}
				}
			}
			e, err := c.Execution.Start(ctx, x)
			if err != nil {
				return err
			}
			if detach {
				fmt.Println(e.ID)
				return nil
			}
			if x.Stdin {
				err = attach(ctx, c, e, true, false, true)
			} else {
				_, err = c.Logs.Copy(ctx, e.ID, os.Stdout, os.Stderr, gap)
			}
			if errors.Is(err, errDetached) {
				left = true
				fmt.Fprintf(os.Stderr, "\r\ndetached from the execution %s\r\n", e.ID)
				return nil
			}
			if err != nil {
				// Interrupted by the user or by an error.
				clean(func(ctx context.Context) error {
					if err := c.Execution.Cancel(ctx, e.ID); err != nil {
						return err
					}
					_, err := c.Execution.Wait(ctx, e.ID)
					return err
				})
				if ctx.Err() != nil {
					return exitError(130)
				}
				return err
			}
			return result(c.Execution.Wait(ctx, e.ID))
		}),
	}
	f := run.Flags()
	f.StringVarP(&x.Name, "name", "n", "", "name of the execution")
	f.StringVarP(&x.WorkingDir, "workdir", "C", "", "working directory, relative to the workspace")
	f.StringArrayVar(&envs, "env", nil, "variable NAME=value, or NAME for the local value")
	f.StringToStringVar(&secretEnv, "secret-env", nil, "secret as a variable: NAME=<local file>")
	f.StringToStringVar(&secretFiles, "secret-file", nil, "secret as a file of $PAWAANPU_SECRETS_DIR: name=<local file>")
	f.BoolVarP(&interactive, "interactive", "i", false, "send the stdin")
	f.BoolVarP(&x.TTY, "tty", "t", false, "allocate a terminal")
	f.BoolVarP(&detach, "detach", "d", false, "leave the command running and show the id")
	f.DurationVar(&x.Timeout, "max-duration", 0, "max duration of the command")
	f.StringVar(&uploadDir, "workspace-from", "", "use a temporary workspace with the content of the directory")
	f.StringVar(&isolation, "isolation", "", "isolation profile of the temporary workspace")

	var offset uint64
	var noFollow bool
	logs := &cobra.Command{
		Use: "logs <execution>", Short: "Show the output of an execution until its end", Args: cobra.ExactArgs(1),
		RunE: o.run(func(ctx context.Context, c *pawaanpu.Client, args []string) error {
			s, err := c.Logs.StreamWithOptions(ctx, args[0], pawaanpu.LogOptions{Offset: offset, NoFollow: noFollow})
			if err != nil {
				return err
			}
			defer s.Close()
			for {
				m, err := s.Recv()
				if errors.Is(err, io.EOF) || ctx.Err() != nil {
					return nil
				}
				if err != nil {
					return err
				}
				if g := m.GetGap(); g != nil {
					gap(g)
				}
				if d := m.GetChunk(); d != nil {
					w := os.Stdout
					if d.Stream == eventspb.LogStream_LOG_STREAM_STDERR {
						w = os.Stderr
					}
					if _, err := w.Write(d.Data); err != nil {
						return err
					}
				}
			}
		}),
	}
	logs.Flags().Uint64Var(&offset, "offset", 0, "offset of the first byte")
	logs.Flags().BoolVar(&noFollow, "no-follow", false, "show only the output available")

	attachCmd := &cobra.Command{
		Use: "attach <execution>", Short: "Attach to a running execution (Ctrl-] to detach from a terminal)", Args: cobra.ExactArgs(1),
		RunE: o.run(func(ctx context.Context, c *pawaanpu.Client, args []string) error {
			e, err := c.Execution.Status(ctx, args[0])
			if err != nil {
				return err
			}
			if err := attach(ctx, c, e, true, true, false); err != nil {
				if errors.Is(err, errDetached) || ctx.Err() != nil {
					return nil
				}
				return err
			}
			return result(c.Execution.Wait(ctx, e.ID))
		}),
	}
	shell := o.shellCommand()
	wait := &cobra.Command{
		Use: "wait <execution>", Short: "Wait for the end; the exit code is that of the command", Args: cobra.ExactArgs(1),
		RunE: o.run(func(ctx context.Context, c *pawaanpu.Client, args []string) error {
			return result(c.Execution.Wait(ctx, args[0]))
		}),
	}
	var grace time.Duration
	cancel := &cobra.Command{
		Use: "cancel <execution>", Short: "Terminate an execution and wait for its end", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return o.run(func(ctx context.Context, c *pawaanpu.Client, args []string) error {
				var err error
				if cmd.Flags().Changed("grace") {
					err = c.Execution.CancelWithGrace(ctx, args[0], grace)
				} else {
					err = c.Execution.Cancel(ctx, args[0])
				}
				if err == nil {
					_, err = c.Execution.Wait(ctx, args[0])
				}
				return err
			})(cmd, args)
		},
	}
	cancel.Flags().DurationVar(&grace, "grace", 0, "time between SIGTERM and SIGKILL (default of the runtime)")
	var all bool
	ps := &cobra.Command{
		Use: "ps [workspace]", Short: "List the executions", Args: cobra.MaximumNArgs(1),
		RunE: o.run(func(ctx context.Context, c *pawaanpu.Client, args []string) error {
			l, err := c.Execution.List(ctx, strings.Join(args, ""), !all)
			if err != nil {
				return err
			}
			items := []*controlpb.Execution{}
			for _, e := range l {
				items = append(items, e.Execution)
			}
			return printList(o, items, "ID WORKSPACE NAME STATE EXIT STARTED", func(e *controlpb.Execution) []interface{} {
				return []interface{}{e.Id, e.WorkspaceId, safe(e.Name), enum(e.State, "EXECUTION_STATE_"), e.ExitCode, when(e.StartedAt)}
			})
		}),
	}
	ps.Flags().BoolVarP(&all, "all", "a", false, "also the finished executions")
	return []*cobra.Command{run, shell, logs, attachCmd, wait, cancel, ps}
}
