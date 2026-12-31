/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"text/tabwriter"

	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/simplestreams"
	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/vm"

	"github.com/spf13/cobra"
	"gopkg.in/yaml.v3"
)

const (
	remotesPath   = ".config/mottainai/pawaanpuctl-remotes.yml"
	simpleStreams = "simplestreams"
)

// remote is a server of images. The names of the fields are those of the file
// of LXD and Incus.
type remote struct {
	Addr     string `yaml:"addr" json:"addr"`
	Protocol string `yaml:"protocol" json:"protocol"`
	builtin  bool
}

type remotes struct {
	Remotes map[string]*remote `yaml:"remotes"`
}

func defaultRemotes() map[string]*remote {
	return map[string]*remote{
		"images": {Addr: "https://images.linuxcontainers.org", Protocol: simpleStreams, builtin: true},
		"ubuntu": {Addr: "https://cloud-images.ubuntu.com/releases", Protocol: simpleStreams, builtin: true},
	}
}

func (r *remote) validate(insecure bool) error {
	if r.Protocol != simpleStreams {
		return fmt.Errorf("unsupported protocol %q: only %s is available", r.Protocol, simpleStreams)
	}
	u, err := url.Parse(r.Addr)
	if err != nil || u.Host == "" || u.Scheme != "https" && u.Scheme != "http" || u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("invalid address %q: use https://<name>/<path>", r.Addr)
	}
	// The checksums of the images are read from the server.
	if u.Scheme == "http" && !insecure && u.Hostname() != "localhost" && !net.ParseIP(u.Hostname()).IsLoopback() {
		return errors.New("with http anyone on the network could replace the images: use https, or --insecure")
	}
	return nil
}

// loadRemotes returns the remotes of the user and the default ones.
func (o *options) loadRemotes() (*remotes, string, error) {
	file := o.remotesFile
	if file == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return nil, "", err
		}
		file = filepath.Join(home, remotesPath)
	}
	data, err := os.ReadFile(file)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, "", err
	}
	l := &remotes{}
	d := yaml.NewDecoder(bytes.NewReader(data))
	d.KnownFields(true)
	if err := d.Decode(l); err != nil && !errors.Is(err, io.EOF) {
		return nil, "", fmt.Errorf("invalid file %s: %w", file, err)
	}
	ans := &remotes{Remotes: defaultRemotes()}
	for name, r := range l.Remotes {
		if r == nil {
			return nil, "", fmt.Errorf("invalid file %s: the remote %s is empty", file, name)
		}
		if err := r.validate(true); err != nil { // Verified by remote add.
			return nil, "", fmt.Errorf("invalid file %s: remote %s: %w", file, name, err)
		}
		ans.Remotes[name] = r
	}
	return ans, file, nil
}

func (r *remotes) save(file string) error {
	l := &remotes{Remotes: maps.Clone(r.Remotes)}
	maps.DeleteFunc(l.Remotes, func(_ string, r *remote) bool { return r.builtin })
	return saveYAML(file, l)
}

func (o *options) completeRemotes(*cobra.Command, []string, string) ([]string, cobra.ShellCompDirective) {
	l, _, err := o.loadRemotes()
	if err != nil {
		return nil, cobra.ShellCompDirectiveError
	}
	return slices.Sorted(maps.Keys(l.Remotes)), cobra.ShellCompDirectiveNoFileComp
}

func (o *options) remoteCommand() *cobra.Command {
	cmd := &cobra.Command{Use: "remote", Short: "Manage the servers of the images for the virtual machines"}
	var force, insecure bool
	protocol := simpleStreams
	add := &cobra.Command{Use: "add <name> <url>", Short: "Add a server of images", Args: cobra.ExactArgs(2),
		Example: "$> pawaanpuctl remote add macaroni https://images.example.org/lxd-images\n$> pawaanpuctl image list macaroni:",
		RunE: func(_ *cobra.Command, args []string) error {
			name, r := args[0], &remote{Addr: strings.TrimRight(args[1], "/"), Protocol: protocol}
			if !profileName.MatchString(name) {
				return fmt.Errorf("invalid name %q: use letters, numbers, dots, - and _", name)
			}
			if err := r.validate(insecure); err != nil {
				return err
			}
			l, file, err := o.loadRemotes()
			if err != nil {
				return err
			}
			if _, ok := l.Remotes[name]; ok && !force {
				return fmt.Errorf("the remote %s already exists: use --force to replace it", name)
			}
			l.Remotes[name] = r
			if err := l.save(file); err != nil {
				return err
			}
			fmt.Printf("Remote %s saved in %s.\n", name, file)
			return nil
		}}
	add.Flags().BoolVar(&force, "force", false, "replace an existing remote")
	add.Flags().BoolVar(&insecure, "insecure", false, "permit http")
	add.Flags().StringVar(&protocol, "protocol", protocol, "protocol of the server")
	list := &cobra.Command{Use: "list", Short: "List the servers of images", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			l, _, err := o.loadRemotes()
			if err != nil {
				return err
			}
			if o.json {
				return json.NewEncoder(os.Stdout).Encode(l.Remotes)
			}
			w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
			fmt.Fprintln(w, "NAME\tURL\tPROTOCOL")
			for _, name := range slices.Sorted(maps.Keys(l.Remotes)) {
				fmt.Fprintf(w, "%s\t%s\t%s\n", name, l.Remotes[name].Addr, l.Remotes[name].Protocol)
			}
			return w.Flush()
		}}
	remove := &cobra.Command{Use: "remove <name>", Short: "Remove a server of images", Args: cobra.ExactArgs(1), ValidArgsFunction: o.completeRemotes,
		RunE: func(_ *cobra.Command, args []string) error {
			l, file, err := o.loadRemotes()
			if err != nil {
				return err
			}
			r, ok := l.Remotes[args[0]]
			if !ok {
				return fmt.Errorf("remote %q not found in %s", args[0], file)
			}
			if r.builtin {
				return fmt.Errorf("the remote %s is always available: replace it with remote add --force", args[0])
			}
			delete(l.Remotes, args[0])
			return l.save(file)
		}}
	cmd.AddCommand(add, list, remove)
	return cmd
}

// images returns the images of <remote>:<name>. Without a version only the last
// one of every product.
func (o *options) images(ctx context.Context, ref, arch, version string) (l []*simplestreams.Image, name string, err error) {
	remote, name, ok := strings.Cut(ref, ":")
	if !ok {
		return nil, "", fmt.Errorf("invalid image %q: use <remote>:<name>", ref)
	}
	all, file, err := o.loadRemotes()
	if err != nil {
		return nil, "", err
	}
	r, ok := all.Remotes[remote]
	if !ok {
		return nil, "", fmt.Errorf("remote %q not found in %s", remote, file)
	}
	if l, err = (&simplestreams.Client{URL: r.Addr}).Images(ctx); err != nil {
		return nil, "", fmt.Errorf("remote %s: %w", remote, err)
	}
	last := ""
	l = slices.DeleteFunc(l, func(i *simplestreams.Image) bool {
		if arch != "all" && i.Arch != arch || version != "" && version != "all" && i.Version != version {
			return true
		}
		old := version == "" && i.Product == last // They are sorted.
		last = i.Product
		return old
	})
	return l, name, nil
}

func imageAlias(i *simplestreams.Image) string {
	if len(i.Aliases) == 0 {
		return i.Product
	}
	return strings.TrimSuffix(i.Aliases[0], "/default")
}

// image returns the only image with a name.
func (o *options) image(ctx context.Context, ref, arch, version string) (*simplestreams.Image, error) {
	l, name, err := o.images(ctx, ref, arch, version)
	if err != nil {
		return nil, err
	}
	l = slices.DeleteFunc(l, func(i *simplestreams.Image) bool { return !i.Match(name) })
	switch len(l) {
	case 0:
		return nil, fmt.Errorf("image %s not found for %s: use image list", ref, arch)
	case 1:
		return l[0], nil
	}
	names := []string{}
	for _, i := range l {
		names = append(names, i.Product)
	}
	return nil, fmt.Errorf("more images have the name %s, use one of: %s", name, strings.Join(names, ", "))
}

// flavorFile is the part of the configuration of pawaanpu-hostd with a flavor.
type flavorFile struct {
	Flavors map[string]*flavorYAML `yaml:"flavors"`
}

type flavorYAML struct {
	Type        string            `yaml:"type"`
	Description string            `yaml:"description"`
	Labels      map[string]string `yaml:"labels"`
	QEMU        vm.QEMU           `yaml:"qemu"`
}

var notName = regexp.MustCompile(`[^a-z0-9]+`)

// firmwares are the paths of the UEFI firmware of the distributions.
var firmwares = []string{"/usr/share/OVMF/OVMF_CODE_4M.fd", "/usr/share/OVMF/OVMF_CODE.fd", "/usr/share/edk2-ovmf/OVMF_CODE.fd",
	"/usr/share/edk2/ovmf/OVMF_CODE.fd", "/usr/share/edk2/x64/OVMF_CODE.4m.fd"}

// findFirmware returns the firmware of this computer, or the first path.
func findFirmware() string {
	for _, f := range firmwares {
		if _, err := os.Stat(f); err == nil {
			return f
		}
	}
	return firmwares[0]
}

func imageFlavor(i *simplestreams.Image, name string, setup bool) *flavorFile {
	base := strings.ToLower(i.OS) + "-" + i.Release
	if i.Variant != "" && i.Variant != "default" {
		base += "-" + i.Variant
	}
	id := strings.Trim(notName.ReplaceAllString(strings.ToLower(base), "-"), "-")
	if name == "" {
		name = id
	}
	q := vm.QEMU{Image: vm.Image{Name: id + "-" + i.Arch, URL: i.URL, SHA256: i.SHA256}, Arch: i.Arch, CPUs: 2, Memory: 2048}
	if setup {
		q.Setup = &vm.Setup{Hooks: []vm.Hook{{Use: vm.HookDaemon}}}
	}
	return &flavorFile{Flavors: map[string]*flavorYAML{name: {Type: "qemu", Description: i.OS + " " + i.Release + ", image " + i.Version,
		Labels: map[string]string{"os": strings.ToLower(i.OS)}, QEMU: q}}}
}

func (o *options) imageCommand() *cobra.Command {
	cmd := &cobra.Command{Use: "image", Short: "Find the images for the virtual machines of pawaanpu-hostd"}
	arch, version := runtime.GOARCH, ""
	cmd.PersistentFlags().StringVar(&arch, "arch", arch, "architecture of the image, for list also all")
	cmd.PersistentFlags().StringVar(&version, "version", "", "version of the image, default the last; for list also all")
	list := &cobra.Command{Use: "list <remote>:[text] [text...]", Short: "List the images with a disk for virtual machines, with all the texts", Args: cobra.MinimumNArgs(1),
		Example: "$> pawaanpuctl image list images: alpine cloud\n$> pawaanpuctl image list ubuntu:24.04",
		RunE: func(cmd *cobra.Command, args []string) error {
			l, text, err := o.images(cmd.Context(), args[0], arch, version)
			if err != nil {
				return err
			}
			for _, v := range append([]string{text}, args[1:]...) {
				l = slices.DeleteFunc(l, func(i *simplestreams.Image) bool {
					return !strings.Contains(strings.ToLower(strings.Join(append([]string{i.Product, i.OS, i.Title}, i.Aliases...), " ")), strings.ToLower(v))
				})
			}
			if o.json {
				return json.NewEncoder(os.Stdout).Encode(l)
			}
			if len(l) == 0 {
				fmt.Fprintln(os.Stderr, "No images with a disk for virtual machines.")
				return nil
			}
			w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
			fmt.Fprintln(w, "NAME\tOS\tRELEASE\tARCH\tVERSION\tSIZE")
			for _, i := range l {
				fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n", clean(imageAlias(i)), clean(i.OS), clean(i.Release), clean(i.Arch), clean(i.Version), imageSize(i))
			}
			return w.Flush()
		}}
	show := &cobra.Command{Use: "show <remote>:<name>", Short: "Write the URL and the checksum of an image", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			i, err := o.image(cmd.Context(), args[0], arch, version)
			if err != nil {
				return err
			}
			if o.json {
				return json.NewEncoder(os.Stdout).Encode(i)
			}
			w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
			for _, v := range [][2]string{{"Product", i.Product}, {"Names", strings.Join(i.Aliases, ", ")}, {"OS", i.OS + " " + i.Release},
				{"Architecture", i.Arch}, {"Version", i.Version}, {"Size", imageSize(i)}, {"URL", i.URL}, {"SHA256", i.SHA256}} {
				fmt.Fprintf(w, "%s:\t%s\n", v[0], clean(v[1]))
			}
			return w.Flush()
		}}
	name, firmware, noSetup := "", "", false
	flavor := &cobra.Command{Use: "flavor <remote>:<name>", Short: "Write the flavor of an image for the configuration of pawaanpu-hostd", Args: cobra.ExactArgs(1),
		Example: "$> pawaanpuctl image flavor ubuntu:24.04 --name ubuntu",
		RunE: func(cmd *cobra.Command, args []string) error {
			i, err := o.image(cmd.Context(), args[0], arch, version)
			if err != nil {
				return err
			}
			f := imageFlavor(i, name, !noSetup)
			for _, v := range f.Flavors {
				if firmware != "" {
					v.QEMU.Firmware = firmware
				} else if i.UEFI && i.Arch == "amd64" {
					v.QEMU.Firmware = findFirmware()
					fmt.Fprintf(os.Stderr, "The image needs UEFI: verify the path of firmware on the host.\n")
				} else if i.Arch == "arm64" {
					fmt.Fprintln(os.Stderr, "Add the option firmware: it's mandatory for arm64.")
				}
			}
			e := yaml.NewEncoder(os.Stdout)
			e.SetIndent(2)
			return errors.Join(e.Encode(f), e.Close())
		}}
	flavor.Flags().StringVar(&name, "name", "", "name of the flavor, default from the image")
	flavor.Flags().StringVar(&firmware, "firmware", "", "path of the UEFI firmware on the host")
	flavor.Flags().BoolVar(&noSetup, "no-setup", false, "the image already contains the daemon")
	for _, c := range []*cobra.Command{list, show, flavor} {
		c.ValidArgsFunction = func(cmd *cobra.Command, args []string, s string) ([]string, cobra.ShellCompDirective) {
			if len(args) > 0 {
				return nil, cobra.ShellCompDirectiveNoFileComp
			}
			l, d := o.completeRemotes(cmd, args, s)
			for i := range l {
				l[i] += ":"
			}
			return l, d | cobra.ShellCompDirectiveNoSpace
		}
	}
	cmd.AddCommand(list, show, flavor)
	return cmd
}

func imageSize(i *simplestreams.Image) string { return fmt.Sprintf("%d MiB", (i.Size+1<<20-1)>>20) }

// clean removes the control characters of a value of a server.
func clean(s string) string {
	return strings.Map(func(r rune) rune {
		if r < ' ' || r >= 0x7f && r < 0xa0 {
			return -1
		}
		return r
	}, s)
}
