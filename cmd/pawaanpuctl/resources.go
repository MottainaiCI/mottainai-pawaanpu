/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package main

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/MottainaiCI/mottainai-pawaanpu/internal/duration"
	pawaanpu "github.com/MottainaiCI/mottainai-pawaanpu/pkg/client"
	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/pki"
	controlpb "github.com/MottainaiCI/mottainai-pawaanpu/pkg/protocol/v1/control"
	eventspb "github.com/MottainaiCI/mottainai-pawaanpu/pkg/protocol/v1/events"

	"github.com/spf13/cobra"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func printJSON(m proto.Message) error {
	data, err := protojson.MarshalOptions{UseProtoNames: true}.Marshal(m)
	if err == nil {
		fmt.Println(string(data))
	}
	return err
}

// printList writes a table or, with --json, an object for every line.
func printList[T proto.Message](o *options, items []T, header string, row func(T) []interface{}) error {
	if o.json {
		for _, i := range items {
			if err := printJSON(i); err != nil {
				return err
			}
		}
		return nil
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, strings.ReplaceAll(header, " ", "\t"))
	for _, i := range items {
		for n, v := range row(i) {
			if n > 0 {
				fmt.Fprint(w, "\t")
			}
			fmt.Fprint(w, v)
		}
		fmt.Fprintln(w)
	}
	return w.Flush()
}

// enum removes the prefix of a protobuf enumeration.
func enum(v fmt.Stringer, prefix string) string {
	return strings.ToLower(strings.TrimPrefix(v.String(), prefix))
}

func when(t *timestamppb.Timestamp) string {
	if t == nil {
		return "-"
	}
	return t.AsTime().Local().Format(time.DateTime)
}

// safe quotes the control characters: the names are chosen by the remote
// processes and could contain escape sequences for the terminal.
func safe(s string) string {
	q := fmt.Sprintf("%q", s)
	return strings.ReplaceAll(strings.ReplaceAll(q[1:len(q)-1], `\"`, `"`), `\\`, `\`)
}

func (o *options) runtimeCommands() []*cobra.Command {
	var (
		follow, replay bool
		filter         eventspb.EventFilter
	)
	info := &cobra.Command{
		Use: "info", Short: "Show the information of the runtime", Args: cobra.NoArgs,
		RunE: o.run(func(ctx context.Context, c *pawaanpu.Client, _ []string) error {
			i, err := c.Runtime.Info(ctx)
			if err != nil {
				return err
			}
			s, err := c.Runtime.SystemInfo(ctx)
			if err != nil {
				return err
			}
			if err := printJSON(i); err != nil {
				return err
			}
			if err := printJSON(s); err != nil {
				return err
			}
			return printJSON(c.Session().Capabilities)
		}),
	}
	health := &cobra.Command{
		Use: "health", Short: "Show the state of the listeners", Args: cobra.NoArgs,
		RunE: o.run(func(ctx context.Context, c *pawaanpu.Client, _ []string) error {
			h, err := c.Runtime.Health(ctx)
			if err != nil {
				return err
			}
			if err := printJSON(h); err != nil {
				return err
			}
			if h.Status != controlpb.HealthResponse_STATUS_SERVING {
				return exitError(1)
			}
			return nil
		}),
	}
	metrics := &cobra.Command{
		Use: "metrics", Short: "Show the metrics", Args: cobra.NoArgs,
		RunE: o.run(func(ctx context.Context, c *pawaanpu.Client, _ []string) error {
			m, err := c.Runtime.Metrics(ctx)
			if err != nil {
				return err
			}
			return printJSON(m)
		}),
	}
	events := &cobra.Command{
		Use: "events", Short: "Show the events, one JSON object for every line", Args: cobra.NoArgs,
		RunE: o.run(func(ctx context.Context, c *pawaanpu.Client, _ []string) error {
			var s *pawaanpu.EventStream
			var err error
			if replay {
				s, err = c.Events.Replay(ctx, &filter, nil)
			} else {
				s, err = c.Events.Subscribe(ctx, &filter, nil)
			}
			if err != nil {
				return err
			}
			defer func() { s.Close() }()
			for {
				m, err := s.Recv()
				if errors.Is(err, io.EOF) && replay && follow {
					next, serr := c.Events.Subscribe(ctx, &filter, s.Cursor())
					if serr != nil {
						return serr
					}
					s.Close()
					s, follow = next, false
					continue
				}
				if errors.Is(err, io.EOF) || ctx.Err() != nil {
					return nil
				}
				if err != nil {
					return err
				}
				if err := printJSON(m); err != nil {
					return err
				}
			}
		}),
	}
	events.Flags().BoolVar(&replay, "replay", false, "show the events still available and exit")
	events.Flags().BoolVarP(&follow, "follow", "f", false, "with --replay, continue with the new events")
	events.Flags().StringVarP(&filter.WorkspaceId, "workspace", "w", "", "only the events of the workspace")
	events.Flags().StringVar(&filter.ExecutionId, "execution", "", "only the events of the execution")
	events.Flags().StringSliceVar(&filter.Types, "type", nil, `types of the events, i.e. "execution.*"`)

	followLogs := false
	logs := &cobra.Command{
		Use: "runtime-logs", Short: "Show the log of the daemon (only for the administrators)", Args: cobra.NoArgs,
		RunE: o.run(func(ctx context.Context, c *pawaanpu.Client, _ []string) error {
			err := c.Logs.Runtime(ctx, followLogs, func(l string) error { _, err := fmt.Println(strings.TrimRight(l, "\n")); return err })
			if ctx.Err() != nil {
				return nil
			}
			return err
		}),
	}
	logs.Flags().BoolVarP(&followLogs, "follow", "f", false, "wait for the new lines")
	return []*cobra.Command{info, health, metrics, events, logs}
}

func (o *options) workspaceCommand() *cobra.Command {
	cmd := &cobra.Command{Use: "workspace", Aliases: []string{"ws"}, Short: "Manage the workspaces"}
	var labels map[string]string
	var quota uint64
	var isolation string
	create := &cobra.Command{
		Use: "create [name]", Short: "Create a workspace and show its id", Args: cobra.MaximumNArgs(1),
		RunE: o.run(func(ctx context.Context, c *pawaanpu.Client, args []string) error {
			w, err := c.Workspaces.Create(ctx, pawaanpu.WorkspaceOptions{Name: strings.Join(args, ""), Labels: labels, QuotaBytes: quota, Isolation: isolation})
			if err != nil {
				return err
			}
			if o.json {
				return printJSON(w.Workspace)
			}
			fmt.Println(w.ID)
			return nil
		}),
	}
	create.Flags().StringToStringVarP(&labels, "label", "l", nil, "labels key=value")
	create.Flags().StringVar(&isolation, "isolation", "", "isolation profile, between those permitted by the runtime")
	create.Flags().Uint64Var(&quota, "quota", 0, "max bytes, checked on the uploads")
	list := &cobra.Command{
		Use: "list", Aliases: []string{"ls"}, Short: "List the workspaces", Args: cobra.NoArgs,
		RunE: o.run(func(ctx context.Context, c *pawaanpu.Client, _ []string) error {
			ws, err := c.Workspaces.List(ctx)
			if err != nil {
				return err
			}
			items := []*controlpb.Workspace{}
			for _, w := range ws {
				items = append(items, w.Workspace)
			}
			return printList(o, items, "ID NAME OWNER ISOLATION CREATED", func(w *controlpb.Workspace) []interface{} {
				isolation := "-"
				if i := w.Isolation; i != nil {
					isolation = i.Profile + " (network " + i.Network
					if i.Arch != "" {
						isolation += ", " + i.Arch
					}
					isolation += ")"
				}
				return []interface{}{w.Id, safe(w.Name), safe(w.Owner), safe(isolation), when(w.CreatedAt)}
			})
		}),
	}
	usage := &cobra.Command{
		Use: "usage <workspace>", Short: "Show the space used", Args: cobra.ExactArgs(1),
		RunE: o.run(func(ctx context.Context, c *pawaanpu.Client, args []string) error {
			u, err := c.Workspaces.Usage(ctx, args[0])
			if err != nil {
				return err
			}
			return printJSON(u)
		}),
	}
	var force bool
	remove := &cobra.Command{
		Use: "remove <workspace>", Aliases: []string{"rm"}, Short: "Remove a workspace and its files", Args: cobra.ExactArgs(1),
		RunE: o.run(func(ctx context.Context, c *pawaanpu.Client, args []string) error {
			return c.Workspaces.Destroy(ctx, args[0], force)
		}),
	}
	remove.Flags().BoolVar(&force, "force", false, "stop the executions and the transfers of the workspace")
	files := &cobra.Command{
		Use: "files <workspace> [path]", Short: "List a directory", Args: cobra.RangeArgs(1, 2),
		RunE: o.run(func(ctx context.Context, c *pawaanpu.Client, args []string) error {
			l, err := c.Filesystem.List(ctx, args[0], append(args, ".")[1])
			if err != nil {
				return err
			}
			return printList(o, l, "MODE TYPE UID GID SIZE MODIFIED PATH", func(f *controlpb.FileInfo) []interface{} {
				return []interface{}{fmt.Sprintf("%04o", f.Mode), enum(f.Type, "FILE_TYPE_"), f.Uid, f.Gid, f.Size, when(f.ModifiedAt), safe(f.Path)}
			})
		}),
	}
	cmd.AddCommand(create, list, usage, remove, files)
	return cmd
}

// readSecret reads a secret from a file or, with -, from the stdin: the values
// on the command line are visible to the other users.
func readSecret(file string) ([]byte, error) {
	if file == "-" {
		return io.ReadAll(os.Stdin)
	}
	return os.ReadFile(file)
}

func (o *options) secretCommand() *cobra.Command {
	cmd := &cobra.Command{Use: "secret", Short: "Manage the secrets"}
	var ttl time.Duration
	var workspace string
	var replace bool
	inject := &cobra.Command{
		Use: "inject <name> <file|->", Short: "Store a secret and show its id", Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			opts := []pawaanpu.SecretOption{}
			if workspace != "" {
				opts = append(opts, pawaanpu.ForWorkspace(workspace))
			}
			if replace {
				if workspace == "" {
					return errors.New("--replace requires --workspace")
				}
				opts = append(opts, pawaanpu.Replacing())
			}
			value, err := readSecret(args[1])
			if err != nil {
				return err
			}
			return o.run(func(ctx context.Context, c *pawaanpu.Client, args []string) error {
				s, err := c.Secrets.Inject(ctx, args[0], value, ttl, opts...)
				if err != nil {
					return err
				}
				fmt.Println(s.ID)
				if l := s.OutdatedExecutionIds; len(l) > 0 {
					fmt.Fprintln(os.Stderr, "the previous value is still in the environment of:", strings.Join(l, " "))
				}
				return nil
			})(cmd, args)
		},
	}
	inject.Flags().DurationVar(&ttl, "ttl", 0, "duration (default of the runtime)")
	inject.Flags().StringVarP(&workspace, "workspace", "w", "", "the secret can be used only in this workspace and is removed with it")
	inject.Flags().BoolVar(&replace, "replace", false, "with --workspace, update the active secret with the same name and keep its id")
	list := &cobra.Command{
		Use: "list", Aliases: []string{"ls"}, Short: "List the references, without the values", Args: cobra.NoArgs,
		RunE: o.run(func(ctx context.Context, c *pawaanpu.Client, _ []string) error {
			l, err := c.Secrets.List(ctx)
			if err != nil {
				return err
			}
			items := []*controlpb.Secret{}
			for _, s := range l {
				items = append(items, s.Secret)
			}
			return printList(o, items, "ID NAME STATE WORKSPACE EXPIRES", func(s *controlpb.Secret) []interface{} {
				return []interface{}{s.Id, safe(s.Name), enum(s.State, "SECRET_STATE_"), s.WorkspaceId, when(s.ExpiresAt)}
			})
		}),
	}
	revoke := &cobra.Command{
		Use: "revoke <secret>", Short: "Remove a secret", Args: cobra.ExactArgs(1),
		RunE: o.run(func(ctx context.Context, c *pawaanpu.Client, args []string) error {
			return c.Secrets.Revoke(ctx, args[0])
		}),
	}
	cmd.AddCommand(inject, list, revoke)
	return cmd
}

func (o *options) transferCommands() []*cobra.Command {
	var replace, noClobber bool
	upload := &cobra.Command{
		Use: "upload <workspace> <local path> <path>", Short: "Upload a file or the content of a directory", Args: cobra.ExactArgs(3),
		RunE: o.run(func(ctx context.Context, c *pawaanpu.Client, args []string) error {
			i, err := os.Stat(args[1])
			if err != nil {
				return err
			}
			opts := []pawaanpu.TransferOption{}
			if replace {
				opts = append(opts, pawaanpu.WithPolicy(controlpb.DestinationPolicy_DESTINATION_POLICY_REPLACE))
			}
			if noClobber {
				opts = append(opts, pawaanpu.WithPolicy(controlpb.DestinationPolicy_DESTINATION_POLICY_FAIL_IF_EXISTS))
			}
			if i.IsDir() {
				return c.Archives.Upload(ctx, args[0], args[1], args[2], opts...)
			}
			return c.Files.Upload(ctx, args[0], args[1], args[2], opts...)
		}),
	}
	upload.Flags().BoolVar(&replace, "replace", false, "replace the destination (default: merge the directories)")
	upload.Flags().BoolVar(&noClobber, "no-clobber", false, "fail if the destination exists")
	upload.MarkFlagsMutuallyExclusive("replace", "no-clobber")
	fetch := &cobra.Command{
		Use: "fetch <workspace> <path> <local path>", Short: "Download a file or the content of a directory", Args: cobra.ExactArgs(3),
		RunE: o.run(func(ctx context.Context, c *pawaanpu.Client, args []string) error {
			i, err := c.Filesystem.Stat(ctx, args[0], args[1])
			if err != nil {
				return err
			}
			if i.Type == controlpb.FileType_FILE_TYPE_DIRECTORY {
				return c.Archives.Fetch(ctx, args[0], args[1], args[2])
			}
			return c.Files.Fetch(ctx, args[0], args[1], args[2])
		}),
	}
	var active bool
	list := &cobra.Command{
		Use: "transfers [workspace]", Short: "List the transfers", Args: cobra.MaximumNArgs(1),
		RunE: o.run(func(ctx context.Context, c *pawaanpu.Client, args []string) error {
			l, err := c.Transfers.List(ctx, strings.Join(args, ""), active)
			if err != nil {
				return err
			}
			return printList(o, l, "ID WORKSPACE DIRECTION STATE BYTES PATH ERROR", func(t *controlpb.Transfer) []interface{} {
				return []interface{}{t.Id, t.WorkspaceId, enum(t.Direction, "TRANSFER_DIRECTION_"),
					enum(t.State, "TRANSFER_STATE_"), t.ContentBytes, safe(t.Path), safe(t.Error)}
			})
		}),
	}
	list.Flags().BoolVar(&active, "active", false, "only the active transfers")
	return []*cobra.Command{upload, fetch, list}
}

// renewCertificate replaces a certificate that ends within before, always if it's zero.
func renewCertificate(out io.Writer, ca *pki.CA, file string, validity, before time.Duration) error {
	l, err := pki.LoadCertificates(file)
	if err != nil {
		return err
	}
	old := l[0]
	end := func(c *x509.Certificate) string { return c.NotAfter.UTC().Format(time.DateOnly) }
	if before != 0 && time.Until(old.NotAfter) > before {
		fmt.Fprintf(out, "%s: not renewed, it expires on %s\n", file, end(old))
		return nil
	}
	der, err := ca.Renew(old, validity)
	if err != nil {
		return err
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		return err
	}
	if validity == 0 && !old.NotAfter.Before(ca.Cert.NotAfter) {
		return fmt.Errorf("it already lasts until the end of the CA, %s: create another CA", end(ca.Cert))
	}
	if err := pki.ReplaceCertificate(file, c); err != nil {
		return err
	}
	fmt.Fprintf(out, "%s: renewed, it expires on %s\n", file, end(c))
	return nil
}

// newPkiCommand creates the certificates without external tools.
func newPkiCommand() *cobra.Command {
	var dir string
	validity, before := duration.Duration(365*24*time.Hour), duration.Duration(0)
	path := func(name string) string { return filepath.Join(dir, name) }
	cmd := &cobra.Command{Use: "pki", Short: "Create the certificates of the runtimes and of the clients"}
	cmd.PersistentFlags().StringVarP(&dir, "dir", "d", ".", "directory of the certificates")
	cmd.PersistentFlags().Var(&validity, "validity", "duration of the certificate, i.e. 90d; renew keeps that of the old one")
	issue := func(file, name string, hosts []string, server bool) error {
		if name == "" || strings.ContainsAny(file, "/\x00") || strings.HasPrefix(file, ".") {
			return fmt.Errorf("invalid name %q", name)
		}
		ca, err := pki.LoadCA(path("ca.crt"), path("ca.key"))
		if err != nil {
			return err
		}
		cert, key, err := ca.Issue(name, hosts, server, time.Duration(validity))
		if err != nil {
			return err
		}
		return pki.WriteFiles(path(file+".crt"), path(file+".key"), cert, key)
	}
	ca := &cobra.Command{
		Use: "ca", Short: "Create ca.crt and ca.key", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if !cmd.Flags().Changed("validity") {
				validity = duration.Duration(10 * 365 * 24 * time.Hour)
			}
			ca, err := pki.NewCA("Mottainai Pawaanpu CA", time.Duration(validity))
			if err != nil {
				return err
			}
			cert, key, err := ca.PEM()
			if err != nil {
				return err
			}
			if err := os.MkdirAll(dir, 0700); err != nil {
				return err
			}
			return pki.WriteFiles(path("ca.crt"), path("ca.key"), cert, key)
		},
	}
	server := &cobra.Command{
		Use: "server <file name> [host or address...]", Short: "Create the certificate of a runtime", Args: cobra.MinimumNArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			return issue(args[0], args[0], append(args[1:], pki.DefaultServerName), true)
		},
	}
	client := &cobra.Command{
		Use: "client <name>", Short: "Create the certificate of a client: the name is its identity", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error { return issue(args[0], args[0], nil, false) },
	}
	renew := &cobra.Command{
		Use: "renew <file name>...", Short: "Extend certificates of this CA, with the same key and names", Args: cobra.MinimumNArgs(1),
		Long: "Extend certificates of this CA. Only <file name>.crt changes: the key, the names and the\n" +
			"addresses remain the same. The key isn't needed.",
		Example: "  pawaanpuctl pki -d pki renew server alice --before 30d",
		RunE: func(cmd *cobra.Command, args []string) error {
			ca, err := pki.LoadCA(path("ca.crt"), path("ca.key"))
			if err != nil {
				return err
			}
			d := time.Duration(0)
			if cmd.Flags().Changed("validity") {
				if d = time.Duration(validity); d <= 0 {
					return errors.New("the validity must be positive")
				}
			}
			for _, name := range args {
				if err := renewCertificate(cmd.OutOrStdout(), ca, path(name+".crt"), d, time.Duration(before)); err != nil {
					return fmt.Errorf("%s: %w", name, err)
				}
			}
			return nil
		},
	}
	renew.Flags().Var(&before, "before", "only if the certificate ends within this time, i.e. 30d (default always)")
	cmd.AddCommand(ca, server, client, renew)
	return cmd
}
