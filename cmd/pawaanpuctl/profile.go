/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"text/tabwriter"

	pawaanpu "github.com/MottainaiCI/mottainai-pawaanpu/pkg/client"

	"github.com/spf13/cobra"
	"gopkg.in/yaml.v3"
)

// profilesPath is the default file of the profiles, relative to the home.
const profilesPath = ".config/mottainai/pawaanpuctl-profiles.yml"

var profileName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)

// profile is a saved connection. It contains the paths of the credentials and
// not their content.
type profile struct {
	Endpoint   string `yaml:"endpoint,omitempty" json:"endpoint,omitempty"`
	Ports      string `yaml:"ports,omitempty" json:"ports,omitempty"`
	Cert       string `yaml:"cert,omitempty" json:"cert,omitempty"`
	Key        string `yaml:"key,omitempty" json:"key,omitempty"`
	CA         string `yaml:"ca,omitempty" json:"ca,omitempty"`
	ServerName string `yaml:"server_name,omitempty" json:"server_name,omitempty"`
	Host       string `yaml:"host,omitempty" json:"host,omitempty"`
	Guest      string `yaml:"guest,omitempty" json:"guest,omitempty"`
}

// fields returns the fields of the profile by the name of their option.
func (p *profile) fields() map[string]*string {
	return map[string]*string{
		"endpoint": &p.Endpoint, "ports": &p.Ports, "cert": &p.Cert, "key": &p.Key, "ca": &p.CA,
		"server-name": &p.ServerName, "host": &p.Host, "guest": &p.Guest,
	}
}

// files returns the fields with a path.
func (p *profile) files() []*string { return []*string{&p.Cert, &p.Key, &p.CA} }

// resolve completes the paths of a file written by hand.
func (p *profile) resolve(file string) error {
	for _, f := range p.files() {
		switch {
		case *f == "":
		case strings.HasPrefix(*f, "~/"):
			home, err := os.UserHomeDir()
			if err != nil {
				return err
			}
			*f = filepath.Join(home, (*f)[2:])
		case !filepath.IsAbs(*f):
			*f = filepath.Join(filepath.Dir(file), *f)
		}
	}
	return nil
}

func (p *profile) validate() error {
	if p.Endpoint == "" && p.Host == "" {
		return errors.New("the endpoint or the option --host is mandatory")
	}
	if p.Guest != "" && p.Host == "" {
		return errors.New("the option --guest requires --host")
	}
	useTLS := p.Host != ""
	if p.Endpoint != "" {
		_, t, err := pawaanpu.ParseEndpoint(p.Endpoint, p.Ports)
		if err != nil {
			return err
		}
		useTLS = useTLS || t
	}
	if useTLS && (p.Cert == "" || p.Key == "" || p.CA == "") {
		return errors.New("the options --cert, --key and --ca are mandatory with vsock, tcp, unix-tls and --host")
	}
	return nil
}

type profiles struct {
	Profiles map[string]*profile `yaml:"profiles"`
}

func (o *options) profilesPath() (string, error) {
	if o.profilesFile != "" {
		return o.profilesFile, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, profilesPath), nil
}

// loadProfiles reads the file of the profiles: without the file there are no
// profiles.
func (o *options) loadProfiles() (*profiles, string, error) {
	ans := &profiles{}
	file, err := o.profilesPath()
	if err != nil {
		return nil, "", err
	}
	data, err := os.ReadFile(file)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, "", err
	}
	d := yaml.NewDecoder(bytes.NewReader(data))
	d.KnownFields(true)
	if err := d.Decode(ans); err != nil && !errors.Is(err, io.EOF) {
		return nil, "", fmt.Errorf("invalid file %s: %w", file, err)
	}
	if ans.Profiles == nil {
		ans.Profiles = map[string]*profile{}
	}
	for name, p := range ans.Profiles {
		if p == nil {
			return nil, "", fmt.Errorf("invalid file %s: the profile %s is empty", file, name)
		}
	}
	return ans, file, nil
}

// save replaces the file, readable only by the user.
func (p *profiles) save(file string) error { return saveYAML(file, p) }

func saveYAML(file string, v any) error {
	data, err := yaml.Marshal(v)
	if err != nil {
		return err
	}
	// A link to the file is kept.
	if target, err := filepath.EvalSymlinks(file); err == nil {
		file = target
	}
	if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(file), ".pawaanpuctl-*") // Mode 0600.
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(data)
	if err = errors.Join(err, tmp.Close()); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), file)
}

// useProfile sets the connection from the selected profile. The options of the
// command line have the precedence; the env variables of the connection are
// ignored, to not mix the credentials of a runtime with the address of another.
func (o *options) useProfile(cmd *cobra.Command) error {
	if o.profile == "" {
		return nil
	}
	for c := cmd; c != nil; c = c.Parent() {
		switch c.Name() {
		case "profile", "pki", "completion", "help", "tui", "remote", "image": // Without a connection, or with its own.
			return nil
		}
	}
	l, file, err := o.loadProfiles()
	if err != nil {
		return err
	}
	p, ok := l.Profiles[o.profile]
	if !ok {
		return fmt.Errorf("profile %q not found in %s", o.profile, file)
	}
	if err := p.resolve(file); err != nil {
		return err
	}
	flags := cmd.Flags()
	if flags.Changed("endpoint") {
		// Another runtime: these values are of the runtime of the profile.
		p.Guest, p.Ports, p.ServerName = "", "", ""
	}
	if p.Endpoint == "" {
		p.Endpoint = "unix"
		if p.Guest == "" && !flags.Changed("endpoint") && !flags.Changed("guest") && !underGuest(cmd) {
			return fmt.Errorf("the profile %q has only a host: add --guest or --endpoint", o.profile)
		}
	}
	dst := map[string]*string{
		"endpoint": &o.endpoint, "ports": &o.ports, "cert": &o.cert, "key": &o.key, "ca": &o.ca,
		"server-name": &o.serverName, "host": &o.host, "guest": &o.guest,
	}
	for name, v := range p.fields() {
		if !flags.Changed(name) {
			*dst[name] = *v
		}
	}
	return nil
}

// underGuest returns true for the commands of the host.
func underGuest(cmd *cobra.Command) bool {
	return cmd.Parent() != nil && cmd.Parent().Name() == "guest"
}

func (o *options) completeProfiles(*cobra.Command, []string, string) ([]string, cobra.ShellCompDirective) {
	l, _, err := o.loadProfiles()
	if err != nil {
		return nil, cobra.ShellCompDirectiveError
	}
	return slices.Sorted(maps.Keys(l.Profiles)), cobra.ShellCompDirectiveNoFileComp
}

func (o *options) profileCommand() *cobra.Command {
	cmd := &cobra.Command{Use: "profile", Short: "Save the connections to use with --profile"}
	var force bool
	create := &cobra.Command{
		Use:   "create <name> [endpoint]",
		Short: "Save a connection with the options --cert, --key, --ca, --ports, --server-name, --host and --guest",
		Example: `$> pawaanpuctl profile create build1 tcp:build1.example.org \
     --cert pki/alice.crt --key pki/alice.key --ca pki/ca.crt
$> pawaanpuctl --profile build1 health`,
		Args: cobra.RangeArgs(1, 2),
		RunE: func(cmd *cobra.Command, args []string) error {
			name := args[0]
			if !profileName.MatchString(name) {
				return fmt.Errorf("invalid name %q: use letters, numbers, dots, - and _", name)
			}
			// Only the options of the command line: the env variables could
			// be of another runtime.
			p := &profile{}
			for opt, v := range p.fields() {
				if cmd.Flags().Changed(opt) {
					*v = cmd.Flag(opt).Value.String()
				}
			}
			if len(args) == 2 {
				if p.Endpoint != "" {
					return errors.New("the endpoint is defined twice")
				}
				p.Endpoint = args[1]
			}
			if err := p.validate(); err != nil {
				return err
			}
			for _, f := range p.files() {
				if *f == "" {
					continue
				}
				abs, err := filepath.Abs(*f)
				if err != nil {
					return err
				}
				if _, err := os.Stat(abs); err != nil {
					return err
				}
				*f = abs
			}
			l, file, err := o.loadProfiles()
			if err != nil {
				return err
			}
			if _, ok := l.Profiles[name]; ok && !force {
				return fmt.Errorf("the profile %s already exists: use --force to replace it", name)
			}
			l.Profiles[name] = p
			if err := l.save(file); err != nil {
				return err
			}
			fmt.Printf("Profile %s saved in %s.\n", name, file)
			return nil
		},
	}
	create.Flags().BoolVar(&force, "force", false, "replace an existing profile")
	list := &cobra.Command{Use: "list", Short: "List the profiles", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			l, _, err := o.loadProfiles()
			if err != nil {
				return err
			}
			if o.json {
				return json.NewEncoder(os.Stdout).Encode(l.Profiles)
			}
			w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
			fmt.Fprintln(w, "NAME\tENDPOINT\tPORTS\tHOST\tGUEST\tCERTIFICATE")
			for _, name := range slices.Sorted(maps.Keys(l.Profiles)) {
				p := l.Profiles[name]
				fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n", name, orDash(p.Endpoint), orDash(p.Ports),
					orDash(p.Host), orDash(p.Guest), orDash(p.Cert))
			}
			return w.Flush()
		}}
	remove := &cobra.Command{Use: "remove <name>", Short: "Remove a profile: the certificates are kept", Args: cobra.ExactArgs(1),
		ValidArgsFunction: o.completeProfiles,
		RunE: func(_ *cobra.Command, args []string) error {
			l, file, err := o.loadProfiles()
			if err != nil {
				return err
			}
			if _, ok := l.Profiles[args[0]]; !ok {
				return fmt.Errorf("profile %q not found in %s", args[0], file)
			}
			delete(l.Profiles, args[0])
			return l.save(file)
		}}
	cmd.AddCommand(create, list, remove)
	return cmd
}
