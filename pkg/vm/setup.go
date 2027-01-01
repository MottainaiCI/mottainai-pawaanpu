/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package vm

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const (
	// HookDaemon is the hook supplied by this package: it installs what is
	// missing of the daemon.
	HookDaemon = "daemon"

	daemonPath   = "/usr/bin/mottainai-pawaanpu"
	servicesPath = "/usr/share/mottainai-pawaanpu/services"
	setupDir     = "setup-"
	setupTimeout = 15 * time.Minute
	// A FAT16 disk has at most 504 MiB.
	maxSetupFiles = 480 << 20
	resultSize    = 1 << 20
)

//go:embed setup.sh
var setupScript string

//go:embed daemon.sh
var daemonScript string

// daemonServices are the files read by daemon.sh, in this order. The init of
// the image can be different from that of the host: all of them are needed.
var daemonServices = []string{"mottainai-pawaanpu.service", "pawaanpu-provision.service", "mottainai-pawaanpu.initd"}

// Setup prepares an image one time, before its first machine. The hooks are
// executed by root in a temporary machine, with access to the network, through
// cloud-init, that must be in the image.
type Setup struct {
	Timeout time.Duration `yaml:"timeout,omitempty"` // Default 15m.
	Hooks   []Hook        `yaml:"hooks"`
}

// Hook is a step of a setup.
type Hook struct {
	// Use is the name of a hook supplied by Pawaanpu, in place of unless and
	// run: only daemon is available.
	Use string `yaml:"use,omitempty"`
	// Source is the daemon to install, with use: daemon. Default
	// /usr/bin/mottainai-pawaanpu.
	Source string `yaml:"source,omitempty"`
	// Services is the directory of the host with the files of systemd and
	// OpenRC for the daemon, with use: daemon. Default
	// /usr/share/mottainai-pawaanpu/services.
	Services string `yaml:"services,omitempty"`

	Name string `yaml:"name,omitempty"`
	// Unless is a command: if it succeeds the hook isn't needed and it's
	// skipped.
	Unless string `yaml:"unless,omitempty"`
	Files  []File `yaml:"files,omitempty"` // Copied before the commands.
	Run    string `yaml:"run,omitempty"`   // Commands of sh.
}

// File is copied from the host to the image.
type File struct {
	Source string `yaml:"source"`
	Path   string `yaml:"path"`
	Mode   string `yaml:"mode,omitempty"` // Default 0644.
}

func (s *Setup) validate() error {
	if s.Timeout == 0 {
		s.Timeout = setupTimeout
	}
	if s.Timeout < 0 {
		return errors.New("invalid setup.timeout")
	}
	if len(s.Hooks) == 0 {
		return errors.New("setup.hooks is empty")
	}
	names := map[string]bool{}
	for i := range s.Hooks {
		h := &s.Hooks[i]
		if h.Name == "" {
			if h.Name = h.Use; h.Use == "" {
				h.Name = "hook" + strconv.Itoa(i+1)
			}
		}
		if err := h.validate(); err != nil {
			return fmt.Errorf("setup: hook %s: %w", h.Name, err)
		}
		if names[h.Name] {
			return fmt.Errorf("setup: hook %s defined more than once", h.Name)
		}
		names[h.Name] = true
	}
	return nil
}

func (h *Hook) validate() error {
	if !imageName.MatchString(h.Name) {
		return errors.New("invalid name: use letters, numbers, dots, - and _")
	}
	switch h.Use {
	case HookDaemon:
		if h.Unless != "" || h.Run != "" || len(h.Files) > 0 {
			return errors.New("use replaces unless, files and run")
		}
		if h.Source == "" {
			h.Source = daemonPath
		}
		if h.Services == "" {
			h.Services = servicesPath
		}
		if !filepath.IsAbs(h.Source) || !filepath.IsAbs(h.Services) {
			return errors.New("source and services must be absolute paths")
		}
	case "":
		if h.Source != "" || h.Services != "" {
			return errors.New("source and services need use: daemon")
		}
		if h.Run == "" && len(h.Files) == 0 {
			return errors.New("run or files is mandatory")
		}
	default:
		return fmt.Errorf("unknown hook %q: only %s is available", h.Use, HookDaemon)
	}
	for i := range h.Files {
		f := &h.Files[i]
		if f.Mode == "" {
			f.Mode = "0644"
		}
		if m, err := strconv.ParseUint(f.Mode, 8, 32); err != nil || m > 0o7777 {
			return fmt.Errorf("invalid mode %q", f.Mode)
		}
		if !filepath.IsAbs(f.Source) || !path.IsAbs(f.Path) || strings.HasSuffix(f.Path, "/") {
			return errors.New("source and path of the files must be absolute")
		}
	}
	return nil
}

// step is a hook ready to be executed: its files are from the host or in
// memory.
type step struct {
	name, unless, run string
	files             []stepFile
}

type stepFile struct {
	source     string // Of the host, or
	data       []byte
	path, mode string // Without a path it's only for the commands, in $HOOK_DIR.
}

func (h *Hook) step(q *QEMU) *step {
	ans := &step{name: h.Name, unless: h.Unless, run: h.Run}
	for _, f := range h.Files {
		ans.files = append(ans.files, stepFile{source: f.Source, path: f.Path, mode: f.Mode})
	}
	if h.Use != HookDaemon {
		return ans
	}
	ans.run = "transport=" + q.Transport + "\n" + daemonScript
	ans.files = []stepFile{{source: h.Source}}
	for _, n := range daemonServices {
		ans.files = append(ans.files, stepFile{source: filepath.Join(h.Services, n)})
	}
	transports := "  vsock:\n    enabled: true\n"
	if q.Transport == "tcp" {
		transports = "  vsock:\n    enabled: false\n  tcp:\n    enabled: true\n    bind_address: 0.0.0.0\n"
	}
	ans.files = append(ans.files, stepFile{data: []byte("agent:\n  name: vm\ntransports:\n" + transports + "execution:\n  user: mottainai-pawaanpu\n")})
	return ans
}

func (s *Setup) steps(q *QEMU) []*step {
	ans := []*step{}
	for i := range s.Hooks {
		ans = append(ans, s.Hooks[i].step(q))
	}
	return ans
}

// digest identifies the result: it changes with the hooks and with the content
// of their files, i.e. a new version of the daemon.
func (s *Setup) digest(q *QEMU) (string, error) {
	l := s.steps(q)
	parts := []string{setupScript, q.Disk, q.Format, q.Arch}
	for _, v := range l {
		parts = append(parts, v.name, v.unless, v.run, strconv.Itoa(len(v.files)))
		for _, f := range v.files {
			h := sha256.New()
			if f.source == "" {
				h.Write(f.data)
			} else if err := readFile(f.source, h); err != nil {
				return "", err
			}
			parts = append(parts, f.path, f.mode, string(h.Sum(nil)))
		}
	}
	return digest(parts...), nil
}

func readFile(name string, w io.Writer) error {
	f, err := os.Open(name)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = io.Copy(w, f)
	return err
}

func quote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// seed writes the disk read by cloud-init: a script for each hook with its
// files, and the list of the calls.
func (s *Setup) seed(q *QEMU, dir, token string) error {
	steps := s.steps(q)
	calls, total := &strings.Builder{}, int64(0)
	write := func(name string, data []byte) error { return os.WriteFile(filepath.Join(dir, name), data, 0600) }
	for i, v := range steps {
		n := fmt.Sprintf("h%d", i+1)
		if err := errors.Join(write(n+".if", []byte(v.unless+"\n")), write(n+".run", []byte(v.run+"\n"))); err != nil {
			return err
		}
		fmt.Fprintf(calls, "begin %s %s %t\n", n, quote(v.name), v.unless != "")
		for j, f := range v.files {
			name := fmt.Sprintf("%s.f%d", n, j+1)
			dst, err := os.OpenFile(filepath.Join(dir, name), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
			if err != nil {
				return err
			}
			if f.source == "" {
				_, err = dst.Write(f.data)
			} else {
				err = readFile(f.source, dst)
			}
			i, serr := dst.Stat()
			if err = errors.Join(err, serr, dst.Close()); err != nil {
				return err
			}
			if total += i.Size(); total > maxSetupFiles {
				return fmt.Errorf("the files of the hooks are larger than %d MiB", maxSetupFiles>>20)
			}
			if f.path != "" {
				fmt.Fprintf(calls, "copy %s %s %s\n", name, quote(f.path), f.mode)
			}
		}
		calls.WriteString("commands\n")
	}
	script := strings.NewReplacer("@TOKEN@", token, "@CALLS@", calls.String()).Replace(setupScript)
	// The disk is searched: the names of the devices depend on the system. The
	// machine is always turned off by cloud-init, also after an error.
	user := `#cloud-config
runcmd:
  - |
    mkdir -p /run/pawaanpu-setup
    for d in /dev/vd[a-z]*; do
      mount -t vfat -o ro "$d" /run/pawaanpu-setup 2>/dev/null || continue
      [ ! -f /run/pawaanpu-setup/setup.sh ] || break
      umount /run/pawaanpu-setup
    done
    sh /run/pawaanpu-setup/setup.sh
power_state:
  mode: poweroff
  timeout: 30
`
	return errors.Join(write("setup.sh", []byte(script)), write("user-data", []byte(user)),
		write("meta-data", []byte("instance-id: pawaanpu-setup\n")))
}

// prepare executes the hooks in a temporary machine and writes its disk, that
// contains only the differences from the image.
func (s *Images) prepare(ctx context.Context, q *QEMU, base, tmp string) error {
	dir, err := os.MkdirTemp(s.Dir, setupDir)
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return err
	}
	token := "pawaanpu-setup " + hex.EncodeToString(b)
	seed := filepath.Join(dir, "seed")
	if err := os.Mkdir(seed, 0700); err != nil {
		return err
	}
	if err := q.Setup.seed(q, seed, token); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, q.Setup.Timeout)
	defer cancel()
	args := []string{"create", "-q", "-f", "qcow2", "-b", base, "-F", q.Format, tmp}
	if q.Disk != "" {
		args = append(args, q.Disk)
	}
	if err := qemuImg(ctx, args...); err != nil {
		return err
	}
	kvm, err := q.kvm()
	if err != nil {
		return err
	}
	accel, cpu := "tcg", "max"
	if kvm {
		accel, cpu = "kvm", "host"
	}
	esc := func(p string) string { return strings.ReplaceAll(p, ",", ",,") }
	result := filepath.Join(dir, "result")
	if err := os.WriteFile(result, make([]byte, resultSize), 0600); err != nil {
		return err
	}
	args = []string{"-name", "pawaanpu-setup", "-nodefaults", "-no-user-config", "-display", "none", "-no-reboot",
		"-sandbox", "on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny",
		"-machine", q.Machine + ",accel=" + accel, "-cpu", cpu, "-smp", strconv.Itoa(q.CPUs), "-m", strconv.Itoa(q.Memory) + "M",
		"-drive", "if=none,id=disk0,format=qcow2,discard=unmap,file=" + esc(tmp), "-device", "virtio-blk-pci,drive=disk0",
		"-blockdev", "driver=vvfat,node-name=seed0,read-only=on,label=CIDATA,dir=" + esc(seed), "-device", "virtio-blk-pci,drive=seed0",
		"-drive", "if=none,id=result0,format=raw,file=" + esc(result), "-device", "virtio-blk-pci,drive=result0,serial=pawaanpu-result",
		"-netdev", "user,id=net0", "-device", archs[q.Arch].net + ",netdev=net0",
		"-device", "virtio-rng-pci", "-chardev", "socket,id=console0,fd=" + consoleFD, "-serial", "chardev:console0"}
	if q.Firmware != "" {
		args = append(args, "-bios", q.Firmware)
	}
	s.log("setup of the image started: %d hooks", len(q.Setup.Hooks))
	start := time.Now()
	console, output, err := newConsole(filepath.Join(dir, consoleFile), q.ConsoleSize)
	if err != nil {
		return err
	}
	defer console.close()
	out := &tailBuffer{}
	cmd := exec.Command(q.Qemu, args...)
	cmd.Stdout, cmd.Stderr = out, out
	cmd.ExtraFiles = []*os.File{nil, output}
	exited, wait, err := spawn(cmd)
	output.Close()
	if err != nil {
		return err
	}
	select {
	case <-exited:
	case <-ctx.Done():
		_ = cmd.Process.Kill()
		<-exited
	}
	console.close()
	boot := []byte(console.String())
	// The machine can write it, but not extend it.
	log, _ := os.ReadFile(result)
	log = bytes.TrimRight(log, "\x00")
	// The output of the last execution remains for the administrator.
	if err := os.WriteFile(strings.TrimSuffix(tmp, ".tmp")+".log", log, 0600); err != nil {
		return err
	}
	failed := ""
	for _, l := range strings.Split(string(log), "\n") {
		if v, ok := strings.CutPrefix(l, token+" "); ok {
			switch {
			case v == "ok" && ctx.Err() == nil && wait() == nil:
				s.log("setup of the image completed in %s", time.Since(start).Round(time.Second))
				return nil
			case strings.HasPrefix(v, "failed "):
				failed = strings.TrimPrefix(v, "failed ")
				log = bytes.ReplaceAll(log, []byte("\n"+l+"\n"), nil)
			case strings.HasPrefix(v, "skipped "):
				s.log("setup of the image: hook %s not needed", strings.TrimPrefix(v, "skipped "))
			}
		}
	}
	if failed != "" {
		return fmt.Errorf("the hook %s failed: %s", failed, tail(log))
	}
	if err := ctx.Err(); errors.Is(err, context.DeadlineExceeded) {
		return fmt.Errorf("not completed after %s: the image needs cloud-init\nconsole: %s", q.Setup.Timeout, tail(boot))
	} else if err != nil {
		return err
	}
	return fmt.Errorf("the machine terminated without a result: %v: %s\nconsole: %s", wait(), out, tail(boot))
}
