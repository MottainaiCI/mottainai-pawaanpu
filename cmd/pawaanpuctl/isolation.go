/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package main

import (
	"bufio"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/MottainaiCI/mottainai-pawaanpu/internal/config"
	pawaanpu "github.com/MottainaiCI/mottainai-pawaanpu/pkg/client"
	controlpb "github.com/MottainaiCI/mottainai-pawaanpu/pkg/protocol/v1/control"

	"github.com/spf13/cobra"
	"golang.org/x/term"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// parseSize accepts also the units of the other tools, i.e. 2G.
func parseSize(s string) (uint64, error) {
	if s != "" && strings.ContainsRune("KMGTkmgt", rune(s[len(s)-1])) {
		s += "iB"
	}
	n, err := config.ParseByteSize(s)
	return uint64(n), err
}

// size formats the bytes with one decimal.
func size(n uint64) string {
	f, unit := float64(n), "B"
	for _, u := range []string{"KiB", "MiB", "GiB", "TiB"} {
		if f < 1024 {
			break
		}
		f, unit = f/1024, u
	}
	if unit == "B" {
		return fmt.Sprintf("%d B", n)
	}
	return fmt.Sprintf("%.1f %s", f, unit)
}

// detailed returns true if the client can manage the profile, so it receives all
// the fields.
func detailed(p *controlpb.Profile) bool { return p.Configured || p.File != "" }

func profileState(p *controlpb.Profile) string {
	s := enum(p.State, "PROFILE_STATE_")
	if p.Cleaning != nil && p.State != controlpb.ProfileState_PROFILE_STATE_REMOVING {
		s += "+clean"
	}
	return s
}

func owners(p *controlpb.Profile) string {
	l := []string{}
	for _, o := range slices.Sorted(maps.Keys(p.Owners)) {
		l = append(l, fmt.Sprintf("%s: %d", safe(o), p.Owners[o]))
	}
	return strings.Join(l, ", ")
}

func (o *options) printProfile(p *controlpb.Profile) error {
	if o.json {
		return printJSON(p)
	}
	line := func(k, v string) {
		if v != "" {
			if k != "" {
				k += ":"
			}
			fmt.Printf("%-12s %s\n", k, v)
		}
	}
	line("name", p.Name)
	line("state", profileState(p))
	line("mode", p.Mode)
	line("network", p.Network)
	line("proxy", safe(strings.Join(append(slices.Clone(p.ProxyAllow), p.ProxyAllowPrivate...), ", ")))
	line("read only", safe(strings.Join(p.ReadOnly, ", ")))
	line("writable", safe(strings.Join(p.Writable, ", ")))
	limits := []string{}
	if p.Memory > 0 {
		limits = append(limits, "memory "+size(p.Memory))
	}
	if p.CpuMillis > 0 {
		limits = append(limits, fmt.Sprintf("cpu %dm", p.CpuMillis))
	}
	if p.Pids > 0 {
		limits = append(limits, fmt.Sprintf("pids %d", p.Pids))
	}
	line("limits", strings.Join(limits, ", "))
	if p.HasRootfs {
		rootfs := safe(p.Rootfs)
		if rootfs == "" {
			rootfs = "yes"
		}
		line("rootfs", rootfs)
		if i := p.RootfsInfo; i != nil {
			line("", fmt.Sprintf("%s, %d files, %s, uploaded by %s on %s", size(i.Bytes), i.Files, i.Arch, safe(i.Author), when(i.UploadedAt)))
			line("sha256", safe(i.Sha256))
		}
		line("root", fmt.Sprint(p.Root))
		line("arch", p.Arch)
	}
	if !detailed(p) {
		return nil
	}
	switch {
	case p.File == "":
		line("defined by", "the configuration")
	case p.Configured:
		line("defined by", safe(p.File)+", in place of the configuration")
	default:
		line("defined by", safe(p.File))
	}
	line("changed", strings.Trim(when(p.ChangedAt), "-"))
	current, previous := "", 0
	for _, r := range p.Revisions {
		if r.Current {
			current = fmt.Sprintf("%d in use, ", r.Number)
		} else {
			previous++
		}
	}
	origin := "from the configuration"
	if p.RevisionsCustom {
		origin = "only for this profile"
	}
	line("revisions", fmt.Sprintf("%s%d previous, max %d %s", current, previous, p.RevisionsMax, origin))
	ws := fmt.Sprint(p.Workspaces)
	if p.Workspaces > 0 {
		ws += fmt.Sprintf(" (%s), %d in use, %d created before the last change", owners(p), p.BusyWorkspaces, p.PreviousWorkspaces)
	}
	line("workspaces", ws)
	if c := p.Cleaning; c != nil {
		what := "all the workspaces"
		if c.PreviousOnly {
			what = "those created before the last change"
		}
		line("cleaning", fmt.Sprintf("%s, when idle for %s and anyway from %s, by %s", what, c.Idle.AsDuration(), when(c.Deadline), safe(c.Author)))
	}
	return nil
}

// cleanFlags are the options that remove the workspaces.
type cleanFlags struct {
	clean, yes    bool
	idle, maxWait time.Duration
}

func (f *cleanFlags) add(cmd *cobra.Command, what string) {
	cmd.Flags().BoolVar(&f.clean, "clean", false, what)
	cmd.Flags().DurationVar(&f.idle, "idle", 10*time.Minute, "with --clean, time without operations before the removal of a workspace")
	cmd.Flags().DurationVar(&f.maxWait, "max-wait", time.Hour, "with --clean, then stop the commands and remove the workspaces anyway")
	cmd.Flags().BoolVarP(&f.yes, "yes", "y", false, "with --clean, don't ask a confirmation")
}

// options returns nil without --clean. It shows what will be removed and asks a
// confirmation.
func (f *cleanFlags) options(ctx context.Context, cmd *cobra.Command, c *pawaanpu.Client, name string) (*pawaanpu.Clean, error) {
	if !f.clean {
		revisions := cmd.Flags().Changed("revisions")
		for _, n := range []string{"idle", "max-wait", "yes"} {
			if cmd.Flags().Changed(n) && !(n == "yes" && revisions) {
				return nil, fmt.Errorf("the option --%s needs --clean", n)
			}
		}
		return nil, nil
	}
	if f.idle < 0 || f.maxWait < 0 {
		return nil, errors.New("invalid time")
	}
	p, err := c.Isolation.Get(ctx, name)
	if err != nil {
		return nil, err
	}
	ans := &pawaanpu.Clean{Idle: f.idle, MaxWait: f.maxWait}
	if ans.Idle == 0 {
		ans.Idle = -1
	}
	if ans.MaxWait == 0 {
		ans.MaxWait = -1
	}
	if p.Workspaces == 0 {
		return ans, nil
	}
	fmt.Fprintf(os.Stderr, "Workspaces of the profile %s: %d (%s), %d in use.\nThey will be removed with their files, when idle for %s and anyway after %s.\n",
		name, p.Workspaces, owners(p), p.BusyWorkspaces, f.idle, f.maxWait)
	if err := f.confirm(); err != nil {
		return nil, err
	}
	return ans, nil
}

func (f *cleanFlags) confirm() error {
	if f.yes {
		return nil
	}
	if !term.IsTerminal(int(os.Stdin.Fd())) {
		return errors.New("confirm with the option --yes")
	}
	fmt.Fprint(os.Stderr, "Continue? [y/N] ")
	answer, _ := bufio.NewReader(os.Stdin).ReadString('\n')
	if a := strings.ToLower(strings.TrimSpace(answer)); a != "y" && a != "yes" {
		return errors.New("canceled")
	}
	return nil
}

// revisionsLimit converts the option --revisions. It shows the revisions that
// will be deleted and asks a confirmation.
func (f *cleanFlags) revisionsLimit(ctx context.Context, c *pawaanpu.Client, name, value string, upload bool) (*controlpb.RevisionsLimit, error) {
	ans := &controlpb.RevisionsLimit{}
	if value != "default" {
		n, err := strconv.ParseUint(value, 10, 32)
		if err != nil {
			return nil, fmt.Errorf("invalid number of revisions %q: use a number or default", value)
		}
		ans.Max = proto.Uint32(uint32(n))
	}
	p, err := c.Isolation.Get(ctx, name)
	if err != nil {
		return nil, err
	}
	keep := int(p.RevisionsDefault)
	if ans.Max != nil {
		keep = int(*ans.Max)
	}
	deleted := []string{}
	for _, r := range p.Revisions {
		if r.Current && !upload {
			continue
		}
		if keep--; keep < 0 {
			deleted = append(deleted, fmt.Sprintf("%d (%s, %s)", r.Number, short(r.Info.GetSha256()), when(r.Info.GetUploadedAt())))
		}
	}
	if len(deleted) == 0 {
		return ans, nil
	}
	fmt.Fprintf(os.Stderr, "Revisions of the profile %s that will be deleted: %s.\n", name, strings.Join(deleted, ", "))
	return ans, f.confirm()
}

func short(sha256 string) string { return safe(sha256[:min(12, len(sha256))]) }

// changeFlags are the options of a profile.
type changeFlags struct {
	network, arch, memory, rootfs string
	proxy                         []string
	root                          bool
	cpu, pids                     uint32
}

func (f *changeFlags) add(cmd *cobra.Command) {
	cmd.Flags().StringVar(&f.rootfs, "rootfs", "", "tar of a complete root filesystem, also compressed with gzip or zstd, - for the standard input")
	cmd.Flags().StringVar(&f.network, "network", "", "none or proxy")
	cmd.Flags().StringSliceVar(&f.proxy, "proxy-allow", nil, "hosts permitted by the proxy, in place of the previous ones")
	cmd.Flags().BoolVar(&f.root, "root", false, "execute the commands as root of the rootfs")
	cmd.Flags().StringVar(&f.arch, "arch", "", "architecture of the rootfs, empty to detect it")
	cmd.Flags().StringVar(&f.memory, "memory", "", "max memory of a workspace, i.e. 2G, 0 without limit")
	cmd.Flags().Uint32Var(&f.cpu, "cpu-millis", 0, "max CPU of a workspace in thousandths, 0 without limit")
	cmd.Flags().Uint32Var(&f.pids, "pids", 0, "max processes of a workspace, 0 without limit")
}

func (f *changeFlags) change(cmd *cobra.Command) (*controlpb.ProfileChange, error) {
	c, set := &controlpb.ProfileChange{}, cmd.Flags().Changed
	if set("network") {
		c.Network = &f.network
	}
	if set("proxy-allow") {
		c.ProxyAllow = &controlpb.HostList{Hosts: f.proxy}
	}
	if set("root") {
		c.Root = &f.root
	}
	if set("arch") {
		c.Arch = &f.arch
	}
	if set("memory") {
		n, err := parseSize(f.memory)
		if err != nil {
			return nil, err
		}
		c.Memory = &n
	}
	if set("cpu-millis") {
		c.CpuMillis = &f.cpu
	}
	if set("pids") {
		c.Pids = &f.pids
	}
	return c, nil
}

// open returns nil without a rootfs.
func (f *changeFlags) open() (io.ReadCloser, []pawaanpu.TransferOption, error) {
	if f.rootfs == "" {
		return nil, nil, nil
	}
	in, total := os.Stdin, ""
	if f.rootfs != "-" {
		var err error
		if in, err = os.Open(f.rootfs); err != nil {
			return nil, nil, err
		}
		i, err := in.Stat()
		if err == nil && i.IsDir() {
			err = fmt.Errorf("%s is a directory: a tar archive is required", f.rootfs)
		}
		if err != nil {
			in.Close()
			return nil, nil, err
		}
		total = " of " + size(uint64(i.Size()))
	}
	opts := []pawaanpu.TransferOption{}
	if term.IsTerminal(int(os.Stderr.Fd())) {
		last := time.Now()
		opts = append(opts, pawaanpu.WithProgress(func(n uint64) {
			if time.Since(last) > 500*time.Millisecond {
				last = time.Now()
				fmt.Fprintf(os.Stderr, "\r\x1b[KSent %s%s", size(n), total)
			}
		}))
	}
	return in, opts, nil
}

func endProgress() {
	if term.IsTerminal(int(os.Stderr.Fd())) {
		fmt.Fprint(os.Stderr, "\r\x1b[K")
	}
}

func (o *options) isolationCommand() *cobra.Command {
	cmd := &cobra.Command{Use: "isolation", Short: "Manage the isolation profiles of the workspaces",
		Long: `Manage the isolation profiles of the workspaces.

The changes are for the new workspaces: those existing keep the rules and the
root filesystem of their creation.`}
	list := &cobra.Command{Use: "list", Aliases: []string{"ls"}, Short: "List the profiles available", Args: cobra.NoArgs,
		RunE: o.run(func(ctx context.Context, c *pawaanpu.Client, _ []string) error {
			l, err := c.Isolation.List(ctx)
			if err != nil {
				return err
			}
			return printList(o, l, "NAME STATE NETWORK ROOTFS WORKSPACES CHANGED", func(p *controlpb.Profile) []interface{} {
				rootfs, ws, changed := "-", "-", (*timestamppb.Timestamp)(nil)
				if i := p.RootfsInfo; i != nil {
					rootfs = short(i.Sha256) + " (" + i.Arch + ")"
				} else if p.Rootfs != "" {
					rootfs = safe(p.Rootfs)
				} else if p.HasRootfs {
					rootfs = "yes"
				}
				if detailed(p) {
					ws, changed = fmt.Sprint(p.Workspaces), p.ChangedAt
				}
				return []interface{}{p.Name, profileState(p), p.Network, rootfs, ws, when(changed)}
			})
		})}
	show := &cobra.Command{Use: "show <profile>", Short: "Show a profile and its workspaces", Args: cobra.ExactArgs(1),
		RunE: o.run(func(ctx context.Context, c *pawaanpu.Client, args []string) error {
			p, err := c.Isolation.Get(ctx, args[0])
			if err != nil {
				return err
			}
			return o.printProfile(p)
		})}

	cf, uf := &changeFlags{}, &changeFlags{}
	from := ""
	create := &cobra.Command{Use: "create <profile>", Short: "Create a profile", Args: cobra.ExactArgs(1)}
	create.RunE = o.run(func(ctx context.Context, c *pawaanpu.Client, args []string) error {
		change, err := cf.change(create)
		if err != nil {
			return err
		}
		in, opts, err := cf.open()
		if err != nil {
			return err
		}
		var r io.Reader
		if in != nil {
			defer in.Close()
			r = in
		}
		p, err := c.Isolation.Create(ctx, args[0], from, change, r, opts...)
		endProgress()
		if err != nil {
			return err
		}
		if !p.Allowed {
			fmt.Fprintf(os.Stderr, "Warn: no client can use the profile %s: add it to isolation_allowed on the configuration of the runtime and restart it\n", p.Name)
		}
		return o.printProfile(p)
	})
	create.Flags().StringVar(&from, "from", "", "copy the options of another profile")
	cf.add(create)

	uc, limit := &cleanFlags{}, ""
	update := &cobra.Command{Use: "update <profile>", Short: "Modify a profile, also its root filesystem", Args: cobra.ExactArgs(1)}
	update.RunE = o.run(func(ctx context.Context, c *pawaanpu.Client, args []string) error {
		change, err := uf.change(update)
		if err != nil {
			return err
		}
		clean, err := uc.options(ctx, update, c, args[0])
		if err != nil {
			return err
		}
		var revisions *controlpb.RevisionsLimit
		if update.Flags().Changed("revisions") {
			if revisions, err = uc.revisionsLimit(ctx, c, args[0], limit, uf.rootfs != ""); err != nil {
				return err
			}
		}
		in, opts, err := uf.open()
		if err != nil {
			return err
		}
		var r io.Reader
		if in != nil {
			defer in.Close()
			r = in
		}
		p, err := c.Isolation.Apply(ctx, &controlpb.UpdateProfileRequest{Name: args[0], Change: change, Clean: clean.Proto(), Revisions: revisions}, r, opts...)
		endProgress()
		if err != nil {
			return err
		}
		return o.printProfile(p)
	})
	uf.add(update)
	uc.add(update, "remove also the workspaces created before the change")
	update.Flags().StringVar(&limit, "revisions", "", "previous rootfs maintained for the profile, or default for the number of the configuration")
	update.Flags().Lookup("yes").Usage = "with --clean or --revisions, don't ask a confirmation"

	history := &cobra.Command{Use: "revisions <profile>", Short: "List the rootfs uploaded that are available", Args: cobra.ExactArgs(1),
		RunE: o.run(func(ctx context.Context, c *pawaanpu.Client, args []string) error {
			p, err := c.Isolation.Get(ctx, args[0])
			if err != nil {
				return err
			}
			if !detailed(p) {
				return errors.New("the revisions are visible only to the clients that manage the profiles")
			}
			slices.SortFunc(p.Revisions, func(a, b *controlpb.RootfsRevision) int { return cmp.Compare(b.Number, a.Number) })
			return printList(o, p.Revisions, "REVISION IN-USE UPLOADED AUTHOR ROOTFS ARCH SIZE WORKSPACES", func(r *controlpb.RootfsRevision) []interface{} {
				used, i := "", r.Info
				if r.Current {
					used = "*"
				}
				return []interface{}{r.Number, used, when(i.GetUploadedAt()), safe(i.GetAuthor()), short(i.GetSha256()), i.GetArch(), size(i.GetBytes()), r.Workspaces}
			})
		})}

	bc, to := &cleanFlags{}, uint32(0)
	rollback := &cobra.Command{Use: "rollback <profile>", Short: "Use again a previous rootfs", Args: cobra.ExactArgs(1),
		Long: `Use again a previous rootfs for the new workspaces. The other options of the
profile aren't modified. The rootfs replaced remains available, see the command
revisions.`}
	rollback.RunE = o.run(func(ctx context.Context, c *pawaanpu.Client, args []string) error {
		if rollback.Flags().Changed("to") && to == 0 {
			return errors.New("invalid revision 0")
		}
		clean, err := bc.options(ctx, rollback, c, args[0])
		if err != nil {
			return err
		}
		p, err := c.Isolation.Rollback(ctx, args[0], to, clean)
		if err != nil {
			return err
		}
		return o.printProfile(p)
	})
	rollback.Flags().Uint32Var(&to, "to", 0, "number of the revision (default: the one before that in use)")
	bc.add(rollback, "remove also the workspaces created before the rollback")

	rc := &cleanFlags{}
	remove := &cobra.Command{Use: "remove <profile>", Aliases: []string{"rm"}, Short: "Remove a profile without workspaces", Args: cobra.ExactArgs(1)}
	remove.RunE = o.run(func(ctx context.Context, c *pawaanpu.Client, args []string) error {
		clean, err := rc.options(ctx, remove, c, args[0])
		if err != nil {
			return err
		}
		removed, err := c.Isolation.Remove(ctx, args[0], clean)
		if err == nil && !removed {
			fmt.Fprintf(os.Stderr, "The profile %s is in drain: it will be removed after its workspaces\n", args[0])
		}
		return err
	})
	rc.add(remove, "remove also its workspaces")

	dc := &cleanFlags{}
	drain := &cobra.Command{Use: "drain <profile>", Short: "Refuse the new workspaces of a profile", Args: cobra.ExactArgs(1),
		Long: `Refuse the new workspaces of a profile. Those existing continue to work, and
without --clean they are never removed.`}
	drain.RunE = o.run(func(ctx context.Context, c *pawaanpu.Client, args []string) error {
		clean, err := dc.options(ctx, drain, c, args[0])
		if err != nil {
			return err
		}
		p, err := c.Isolation.Drain(ctx, args[0], clean)
		if err != nil {
			return err
		}
		return o.printProfile(p)
	})
	dc.add(drain, "remove the existing workspaces")

	undrain := &cobra.Command{Use: "undrain <profile>", Short: "Make a profile available and stop its cleaning or removal", Args: cobra.ExactArgs(1),
		RunE: o.run(func(ctx context.Context, c *pawaanpu.Client, args []string) error {
			_, err := c.Isolation.Undrain(ctx, args[0])
			return err
		})}
	reload := &cobra.Command{Use: "reload", Short: "Read again the files of the profiles, after a change by hand", Args: cobra.NoArgs,
		RunE: o.run(func(ctx context.Context, c *pawaanpu.Client, _ []string) error {
			r, err := c.Isolation.Reload(ctx)
			if err != nil {
				return err
			}
			if o.json {
				err = printJSON(r)
			} else {
				for _, x := range []struct {
					what  string
					names []string
				}{{"created", r.Created}, {"updated", r.Updated}, {"removed", r.Removed}} {
					for _, n := range x.names {
						fmt.Println(x.what, n)
					}
				}
				for _, e := range r.Errors {
					fmt.Fprintln(os.Stderr, "Error:", safe(e))
				}
			}
			if err == nil && len(r.Errors) > 0 {
				return errors.New("some files aren't valid: their profiles aren't changed")
			}
			return err
		})}
	cmd.AddCommand(list, show, create, update, history, rollback, remove, drain, undrain, reload)
	return cmd
}
