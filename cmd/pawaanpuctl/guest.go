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
	"text/tabwriter"
	"time"

	"github.com/MottainaiCI/mottainai-pawaanpu/internal/duration"
	pawaanpu "github.com/MottainaiCI/mottainai-pawaanpu/pkg/client"
	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/integration/host"

	"github.com/spf13/cobra"
)

// manage returns the client of the management of pawaanpu-hostd.
func (o *options) manage() (*host.Client, error) {
	if o.host == "" || o.cert == "" || o.key == "" || o.ca == "" {
		return nil, errors.New("the options --host, --cert, --key and --ca are mandatory")
	}
	c, err := pawaanpu.ClientTLS(o.cert, o.key, o.ca, "")
	if err != nil {
		return nil, err
	}
	return host.New(o.host, c)
}

// dialGuest connects to a machine of the user: its credentials are supplied by
// the host.
func (o *options) dialGuest(ctx context.Context) (*pawaanpu.Client, error) {
	h, err := o.manage()
	if err != nil {
		return nil, err
	}
	defer h.Close()
	g, err := h.Wait(ctx, o.guest)
	if err != nil {
		return nil, err
	}
	return o.dialRuntime(ctx, h, g)
}

// dialRuntime connects to a guest with the credentials received from the host.
func (o *options) dialRuntime(ctx context.Context, h *host.Client, g *host.Guest) (*pawaanpu.Client, error) {
	e, c, err := h.Runtime(g)
	if err != nil {
		return nil, err
	}
	co := o.client()
	co.TLS = c
	return pawaanpu.Dial(ctx, e, co)
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// unshare removes a user and waits for the machine: without its confirmation a
// certificate saved could still be used.
func unshare(c *host.Client, ctx context.Context, id, user string) error {
	r, err := c.RemoveMember(ctx, id, user)
	if err != nil || r.State != host.RevocationPending {
		return err
	}
	fmt.Fprintf(os.Stderr, "Warn: %s is removed from %s, but the revocation is pending: %s\n", user, id, r.Reason)
	for {
		select {
		case <-ctx.Done():
			return fmt.Errorf("the machine %s didn't confirm the revocation of %s: the host continues to try", id, user)
		case <-time.After(2 * time.Second):
		}
		g, err := c.Get(ctx, id, 0)
		switch {
		case host.IsNotFound(err): // Removed, with its certificates.
			return nil
		case err != nil && ctx.Err() == nil:
			return err
		case err == nil && !slices.Contains(g.RevocationPending, user):
			return nil
		}
	}
}

// guestCommand controls the guests of a host through the management of
// pawaanpu-hostd: it isn't an operation of a runtime, that could be stopped.
func (o *options) guestCommand() *cobra.Command {
	var wait, ttl time.Duration
	var share []string
	persistent := false
	run := func(f func(ctx context.Context, c *host.Client, args []string) error) func(*cobra.Command, []string) error {
		return func(cmd *cobra.Command, args []string) error {
			c, err := o.manage()
			if err != nil {
				return err
			}
			defer c.Close()
			ctx, cancel := context.WithTimeout(cmd.Context(), wait)
			defer cancel()
			return f(ctx, c, args)
		}
	}
	show := func(g *host.Guest) error {
		if o.json {
			g.Access = nil
			return json.NewEncoder(os.Stdout).Encode(g)
		}
		fmt.Println(g.ID)
		return nil
	}
	cmd := &cobra.Command{Use: "guest", Short: "Create and control the guests of a host with pawaanpu-hostd"}
	cmd.PersistentFlags().DurationVar(&wait, "wait", 5*time.Minute, "max time for the end of the operation")
	cmd.AddCommand(&cobra.Command{Use: "list", Short: "List the guests and the actions permitted", Args: cobra.NoArgs,
		RunE: run(func(ctx context.Context, c *host.Client, _ []string) error {
			l, err := c.List(ctx)
			if err != nil {
				return err
			}
			if o.json {
				return json.NewEncoder(os.Stdout).Encode(l)
			}
			w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
			// These columns are only for the machines that declare them.
			addresses := slices.ContainsFunc(l, func(g host.Guest) bool { return len(g.System.Addresses()) > 0 })
			system := slices.ContainsFunc(l, func(g host.Guest) bool { return g.System != nil })
			// This one only if there are more discovery.
			names := map[string]bool{}
			for _, g := range l {
				if g.Source != "" {
					names[g.Source] = true
				}
			}
			sources, title := len(names) > 1, ""
			if sources {
				title = "SOURCE\t"
			}
			if addresses {
				title += "ADDRESSES\t"
			}
			if system {
				title += "CPU\tDISK\t"
			}
			fmt.Fprintln(w, "ID\tSTATE\tHEALTHY\tOWNER\tEXPIRES\t"+title+"ACTIONS")
			for _, g := range l {
				expires := "-"
				if g.Persistent {
					expires = "never"
				}
				if g.ExpiresAt != nil {
					expires = g.ExpiresAt.UTC().Format("2006-01-02 15:04:05")
				}
				declared := ""
				if sources {
					declared = orDash(g.Source) + "\t"
				}
				if addresses {
					declared += orDash(strings.Join(g.System.Addresses(), ",")) + "\t"
				}
				if system {
					declared += orDash(g.System.CPU()) + "\t" + orDash(g.System.Disk()) + "\t"
				}
				fmt.Fprintf(w, "%s\t%s\t%t\t%s\t%s\t%s%s\n", g.ID, orDash(g.State), g.Healthy, orDash(g.Owner), expires, declared, orDash(strings.Join(g.Actions, ",")))
			}
			return w.Flush()
		})})
	cmd.AddCommand(&cobra.Command{Use: "flavors", Short: "List the types of machines that you can create", Args: cobra.NoArgs,
		RunE: run(func(ctx context.Context, c *host.Client, _ []string) error {
			l, err := c.Flavors(ctx)
			if err != nil {
				return err
			}
			if o.json {
				return json.NewEncoder(os.Stdout).Encode(l)
			}
			w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
			// The column is only for who can create persistent machines.
			any := slices.ContainsFunc(l, func(f host.Flavor) bool { return f.Persistent })
			title := ""
			if any {
				title = "PERSISTENT\t"
			}
			// Also this one, only if an image isn't ready.
			waiting := slices.ContainsFunc(l, func(f host.Flavor) bool { return f.State != "" && f.State != host.FlavorReady })
			if waiting {
				title += "STATE\t"
			}
			fmt.Fprintln(w, "FLAVOR\tTYPE\tARCH\tCPUS\tMEMORY\tNETWORK\t"+title+"DESCRIPTION")
			for _, f := range l {
				p := ""
				switch {
				case f.PersistentOnly:
					p = "only\t"
				case f.Persistent:
					p = "yes\t"
				case any:
					p = "no\t"
				}
				if waiting {
					p += f.State + "\t"
				}
				fmt.Fprintf(w, "%s\t%s\t%s\t%d\t%d MiB\t%s\t%s%s\n", f.Name, f.Type, f.Arch, f.CPUs, f.MemoryMiB, f.Network, p, f.Description)
			}
			return w.Flush()
		})})
	create := &cobra.Command{Use: "create <flavor>", Short: "Create a machine, wait until it's ready and write its id: use it with --guest", Args: cobra.ExactArgs(1),
		RunE: run(func(ctx context.Context, c *host.Client, args []string) error {
			g, err := c.Create(ctx, host.Create{Flavor: args[0], TTLSeconds: uint32(ttl / time.Second), Members: share, Persistent: persistent})
			if err != nil {
				return err
			}
			id := g.ID
			if g, err = c.Wait(ctx, id); err != nil {
				if ctx.Err() != nil { // Nobody knows its id.
					dctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
					defer cancel()
					_ = c.Destroy(dctx, id)
				}
				return err
			}
			return show(g)
		})}
	renew := &cobra.Command{Use: "renew <guest>", Short: "Move the expiration of a machine, from now", Args: cobra.ExactArgs(1),
		RunE: run(func(ctx context.Context, c *host.Client, args []string) error {
			g, err := c.Renew(ctx, args[0], ttl)
			if err != nil {
				return err
			}
			return show(g)
		})}
	for _, x := range []*cobra.Command{create, renew} {
		x.Flags().Var((*duration.Duration)(&ttl), "ttl", "duration of the machine, i.e. 12h or 7d (default that of the host)")
	}
	create.Flags().BoolVar(&persistent, "persistent", false, "without expiration, it restarts with the host: the host must permit it")
	create.Flags().StringSliceVar(&share, "share", nil, "other users that can enter in the machine")
	each := func(f func(*host.Client, context.Context, string, string) error) func(*cobra.Command, []string) error {
		return run(func(ctx context.Context, c *host.Client, args []string) error {
			for _, u := range args[1:] {
				if err := f(c, ctx, args[0], u); err != nil {
					return err
				}
			}
			return nil
		})
	}
	cmd.AddCommand(&cobra.Command{Use: "share <guest> <user>...", Short: "Permit to other users to enter in a machine", Args: cobra.MinimumNArgs(2),
		RunE: each((*host.Client).Share)}, &cobra.Command{Use: "unshare <guest> <user>...",
		Short: "Remove users from a machine, with their connections and their commands, and wait until it confirms", Args: cobra.MinimumNArgs(2), RunE: each(unshare)})
	cmd.AddCommand(create, renew, &cobra.Command{Use: "destroy <guest>", Short: "Remove a machine created from a flavor, with all its files", Args: cobra.ExactArgs(1),
		RunE: run(func(ctx context.Context, c *host.Client, args []string) error { return c.Destroy(ctx, args[0]) })})
	for _, action := range []string{"start", "stop", "reboot", "pause", "resume"} {
		cmd.AddCommand(&cobra.Command{Use: action + " <guest>", Short: strings.ToUpper(action[:1]) + action[1:] + " a guest", Args: cobra.ExactArgs(1),
			RunE: run(func(ctx context.Context, c *host.Client, args []string) error { return c.Action(ctx, args[0], action) })})
	}
	cmd.AddCommand(o.drainCommands(run)...)
	cmd.AddCommand(o.guestEventsCommand())
	return cmd
}
