/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/integration/host"

	"github.com/spf13/cobra"
)

type guestRun func(func(ctx context.Context, c *host.Client, args []string) error) func(*cobra.Command, []string) error

// oneOrAll verifies the arguments of the commands with the option --all.
func oneOrAll(all *bool) cobra.PositionalArgs {
	return func(_ *cobra.Command, args []string) error {
		if len(args) > 1 || (len(args) == 1) == *all {
			return errors.New("specify a guest or --all")
		}
		return nil
	}
}

func (o *options) drainCommands(run guestRun) []*cobra.Command {
	var reboot, all, detach bool
	var limit time.Duration
	// targets returns the guests selected on which an action is permitted.
	targets := func(ctx context.Context, c *host.Client, args []string, action string, states ...string) ([]string, error) {
		if !all {
			return args, nil
		}
		l, err := c.List(ctx)
		ids := []string{}
		for _, g := range l {
			if slices.Contains(g.Actions, action) && slices.Contains(states, g.State) {
				ids = append(ids, g.ID)
			}
		}
		return ids, err
	}
	drain := &cobra.Command{Use: "drain [<guest>]", Short: "Stop the new work on a guest and wait for the end of its connections, with an optional reboot",
		Long: `Stop the new work on a guest: the clients that respect the drain, i.e.
mottainai-agent and pawaanpu-mcp, don't use it for new work. The command waits
until the guest doesn't have connections, or with --reboot until it's available
again. At the end of --wait the guest remains in drain.`,
		Args: oneOrAll(&all),
		RunE: run(func(ctx context.Context, c *host.Client, args []string) error {
			if limit != 0 && !reboot {
				return errors.New("the option --max-wait needs --reboot")
			}
			ids, err := targets(ctx, c, args, "drain", "", host.Running, host.Drain, host.DrainReboot)
			if err != nil {
				return err
			}
			failed := []error{}
			access := map[string]string{} // Its certificate changes with a restart.
			started := []string{}
			for _, id := range ids {
				if before, err := c.Get(ctx, id, 0); err == nil && before.Access != nil {
					access[id] = before.Access.CA
				}
				if _, err := c.Drain(ctx, id, host.DrainOptions{Reboot: reboot, MaxWaitSeconds: uint32(limit / time.Second)}); err != nil {
					failed = append(failed, fmt.Errorf("%s: %w", id, err))
					continue
				}
				started = append(started, id)
			}
			for _, id := range started {
				if !detach {
					if err := waitDrain(ctx, c, id, reboot, access[id]); err != nil {
						failed = append(failed, fmt.Errorf("%s: %w", id, err))
						continue
					}
				}
				if !o.json {
					fmt.Println(id)
				}
			}
			if o.json {
				l, err := c.List(ctx)
				if err != nil {
					return err
				}
				l = slices.DeleteFunc(l, func(g host.Guest) bool { return !slices.Contains(started, g.ID) })
				if err := json.NewEncoder(os.Stdout).Encode(l); err != nil {
					return err
				}
			}
			return errors.Join(failed...)
		})}
	drain.Flags().BoolVar(&reboot, "reboot", false, "restart the guest at the end of its connections, then it's available again")
	drain.Flags().DurationVar(&limit, "max-wait", 0, "with --reboot, restart the guest anyway after this time (default 1h)")
	drain.Flags().BoolVar(&detach, "detach", false, "don't wait")
	undrain := &cobra.Command{Use: "undrain [<guest>]", Short: "Make available again a guest in drain", Args: oneOrAll(&all),
		RunE: run(func(ctx context.Context, c *host.Client, args []string) error {
			ids, err := targets(ctx, c, args, "undrain", host.Drain, host.DrainReboot)
			if err != nil {
				return err
			}
			failed := []error{}
			for _, id := range ids {
				if err := c.Action(ctx, id, "undrain"); err != nil {
					failed = append(failed, fmt.Errorf("%s: %w", id, err))
				}
			}
			return errors.Join(failed...)
		})}
	for _, c := range []*cobra.Command{drain, undrain} {
		c.Flags().BoolVar(&all, "all", false, "all the guests on which it's permitted")
	}
	return []*cobra.Command{drain, undrain}
}

func waitDrain(ctx context.Context, c *host.Client, id string, reboot bool, ca string) error {
	n := 0
	for {
		g, err := c.Get(ctx, id, 0)
		switch {
		case ctx.Err() != nil:
			return fmt.Errorf("the guest remains in drain with %d connections: %w", n, ctx.Err())
		case err != nil:
			return err
		case g.State == host.Failed:
			return errors.New("the reboot failed: " + g.Error)
		case !reboot && g.State == host.Drain && *g.Connections == 0:
			return nil
		case !reboot && g.State != host.Drain:
			return errors.New("the drain was interrupted: the state is " + g.State)
		case reboot && g.State == host.Drain:
			return errors.New("the reboot failed or was replaced by a drain: the guest remains in drain")
		case reboot && g.State == host.Running:
			if ca != "" && g.Access != nil && g.Access.CA == ca {
				return errors.New("the reboot was canceled")
			}
			return nil
		case reboot && g.State == host.Stopped && g.Persistent:
			return errors.New("the guest was stopped")
		}
		if g.Connections != nil {
			n = *g.Connections
		}
		select {
		case <-ctx.Done():
		case <-time.After(time.Second):
		}
	}
}

func (o *options) guestEventsCommand() *cobra.Command {
	var follow, recent bool
	var after string
	cmd := &cobra.Command{Use: "events", Short: "Show the events of your machines, or of the guests permitted to an auditor", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if recent && after != "" {
				return errors.New("the options --new and --after can't be used together")
			}
			c, err := o.manage()
			if err != nil {
				return err
			}
			defer c.Close()
			ctx := cmd.Context()
			if recent {
				after = host.CursorNow
			}
			wait := time.Duration(0)
			for {
				e, err := c.Events(ctx, after, wait)
				if err != nil {
					var he *host.Error
					if !follow || ctx.Err() != nil || errors.As(err, &he) {
						return err
					}
					fmt.Fprintln(os.Stderr, "Warn:", err)
					select {
					case <-ctx.Done():
						return nil
					case <-time.After(3 * time.Second):
					}
					continue
				}
				if e.Gap != nil {
					fmt.Fprintf(os.Stderr, "Warn: some events aren't available anymore: %s\n", e.Gap.Reason)
				}
				for i := range e.Events {
					if o.json {
						err = json.NewEncoder(os.Stdout).Encode(&e.Events[i])
					} else {
						_, err = fmt.Println(eventLine(&e.Events[i]))
					}
					if err != nil {
						return err
					}
				}
				after = e.Cursor
				switch {
				case follow:
					wait = 50 * time.Second
				case len(e.Events) == 0:
					return nil
				}
			}
		}}
	cmd.Flags().BoolVarP(&follow, "follow", "f", false, "wait for the new events")
	cmd.Flags().BoolVar(&recent, "new", false, "only the events after the start of the command, with --follow")
	cmd.Flags().StringVar(&after, "after", "", "only the events after a cursor <instance>:<sequence>")
	return cmd
}

func eventLine(e *host.Event) string {
	s := fmt.Sprintf("%s  %-16s  %s", e.Time.UTC().Format("2006-01-02 15:04:05"), e.Type, orDash(e.Guest))
	for _, x := range [][2]string{{"actor", e.Actor}, {"owner", e.Owner}, {"action", e.Action}, {"member", e.Member}, {"state", e.State}} {
		if x[1] != "" {
			s += "  " + x[0] + "=" + x[1]
		}
	}
	if e.Persistent {
		s += "  persistent"
	}
	if e.Reason != "" {
		s += "  (" + strings.ReplaceAll(e.Reason, "\n", " ") + ")"
	}
	return s
}
