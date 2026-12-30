//go:build linux && (amd64 || arm64)

/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package isolation

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"

	"github.com/MottainaiCI/mottainai-pawaanpu/internal/config"

	"golang.org/x/sys/unix"
)

// initName is the argv[0] that selects the init of the namespace.
const initName = "pawaanpu-sandbox"

// File descriptors of the init.
const (
	commandFD = 3
	statusFD  = 4
	netnsFD   = 5
)

// Directories of the system available read-only, if they exist.
var systemDirs = []string{"/usr", "/bin", "/sbin", "/lib", "/lib32", "/lib64", "/libx32", "/etc", "/opt"}

func init() {
	if len(os.Args) != 1 || os.Args[0] != initName {
		return
	}
	// The namespaces, the capabilities and the filters are of the thread.
	runtime.LockOSThread()
	status := os.NewFile(statusFD, "status")
	unix.CloseOnExec(statusFD)
	send := func(m message) { _ = json.NewEncoder(status).Encode(m) }
	pid, err := start()
	if err != nil {
		send(message{Error: err.Error()})
		os.Exit(125)
	}
	send(message{})
	ws := wait(pid)
	n := int(ws)
	send(message{Status: &n})
	// The end of the init kills the other processes of the namespace.
	if ws.Signaled() {
		os.Exit(128 + int(ws.Signal()))
	}
	os.Exit(ws.ExitStatus())
}

func start() (int, error) {
	in := os.NewFile(commandFD, "command")
	c := &Command{}
	err := json.NewDecoder(in).Decode(c)
	in.Close()
	if err != nil {
		return 0, fmt.Errorf("invalid command: %w", err)
	}
	if n := c.Spec.Network; n != "host" {
		if err := unix.Setns(netnsFD, unix.CLONE_NEWNET); err != nil {
			return 0, fmt.Errorf("network: %w", err)
		}
		unix.Close(netnsFD)
	}
	// Here and not with the clone: the root of the namespace must be the
	// cgroup of the execution.
	if err := unix.Unshare(unix.CLONE_NEWCGROUP); err != nil {
		return 0, fmt.Errorf("cgroup namespace: %w", err)
	}
	mounts := c.mounts
	var last *launcher
	if c.Spec.Rootfs != "" {
		mounts = c.rootfsMounts
		if last, err = c.newLauncher(); err != nil {
			return 0, err
		}
	}
	if err := mounts(); err != nil {
		return 0, err
	}
	if c.Probe {
		return 0, restrict(nil, false)
	}
	command, err := lookPath(c.Args[0], c.path(), c.dir())
	if err != nil {
		return 0, err
	}
	signals := make(chan os.Signal, 16)
	signal.Notify(signals)
	pid := 0
	if c.Spec.Rootfs != "" {
		pid, err = last.run(c, command)
	} else if err = restrict(nil, false); err == nil {
		pid, err = syscall.ForkExec(command, c.Args, &syscall.ProcAttr{Dir: c.dir(), Env: c.Env, Files: []uintptr{0, 1, 2},
			Sys: &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: c.Spec.UID, Gid: c.GID, Groups: c.Groups}}})
		if err != nil {
			err = fmt.Errorf("error on start the command: %w", err)
		}
	}
	if err != nil {
		return 0, err
	}
	// Nothing to do as root from here.
	err = syscall.Setgroups(nil)
	if err == nil {
		err = syscall.Setresgid(int(c.GID), int(c.GID), int(c.GID))
	}
	if err == nil {
		err = syscall.Setresuid(int(c.Spec.UID), int(c.Spec.UID), int(c.Spec.UID))
	}
	if err != nil {
		return 0, err
	}
	null, err := os.OpenFile("/dev/null", os.O_RDWR, 0)
	if err != nil {
		return 0, err
	}
	for fd := range 3 { // The end of the output is that of the command.
		if err := unix.Dup3(int(null.Fd()), fd, 0); err != nil {
			return 0, err
		}
	}
	go forward(signals, pid)
	return pid, nil
}

// forward sends to the command the signals received by the group of the init, if
// the command (a shell) has moved to another group.
func forward(signals chan os.Signal, pid int) {
	own := unix.Getpgrp()
	for s := range signals {
		switch s {
		case unix.SIGCHLD, unix.SIGURG, unix.SIGPIPE, unix.SIGWINCH, unix.SIGTTIN, unix.SIGTTOU, unix.SIGTSTP, unix.SIGCONT:
			continue
		}
		if g, err := unix.Getpgid(pid); err == nil && g != own {
			_ = unix.Kill(-g, s.(syscall.Signal))
		}
	}
}

// wait reaps all the processes until the end of the command.
func wait(pid int) syscall.WaitStatus {
	for {
		var ws syscall.WaitStatus
		p, err := syscall.Wait4(-1, &ws, 0, nil)
		if p == pid {
			return ws
		}
		if err != nil && !errors.Is(err, syscall.EINTR) {
			return syscall.WaitStatus(125 << 8)
		}
	}
}

func lookPath(name, pathEnv, dir string) (string, error) {
	if strings.Contains(name, "/") {
		if !filepath.IsAbs(name) {
			// The directory of ForkExec is changed before the exec.
			name = filepath.Join(dir, name)
		}
		return name, nil
	}
	for _, d := range filepath.SplitList(pathEnv) {
		if !filepath.IsAbs(d) {
			continue
		}
		p := filepath.Join(d, name)
		if i, err := os.Stat(p); err == nil && i.Mode().IsRegular() && i.Mode()&0111 != 0 {
			return p, nil
		}
	}
	return "", fmt.Errorf("command %q not found", name)
}

const (
	attrBase     = unix.MOUNT_ATTR_NOSUID | unix.MOUNT_ATTR_NODEV
	attrReadOnly = attrBase | unix.MOUNT_ATTR_RDONLY
)

// bind mounts a directory or a file of the host on the new root.
func bind(source, target string, attr uint64) error {
	info, err := os.Stat(source)
	if err != nil {
		return err
	}
	if info.IsDir() {
		err = os.MkdirAll(target, 0755)
	} else if err = os.MkdirAll(filepath.Dir(target), 0755); err == nil {
		var f *os.File
		if f, err = os.OpenFile(target, os.O_CREATE|os.O_WRONLY, 0644); err == nil {
			f.Close()
		} else if _, serr := os.Stat(target); serr == nil {
			err = nil // On a directory read-only.
		}
	}
	if err != nil {
		return err
	}
	if err := unix.Mount(source, target, "", unix.MS_BIND|unix.MS_REC, ""); err != nil {
		return fmt.Errorf("mount %s: %w", source, err)
	}
	if err := unix.MountSetattr(unix.AT_FDCWD, target, unix.AT_RECURSIVE, &unix.MountAttr{Attr_set: attr}); err != nil {
		return fmt.Errorf("mount attributes of %s: %w", source, err)
	}
	return nil
}

// mounts creates the root of the command: only what is mounted here exists.
func (c *Command) mounts() error {
	if err := unix.Mount("", "/", "", unix.MS_PRIVATE|unix.MS_REC, ""); err != nil {
		return fmt.Errorf("mount namespace: %w", err)
	}
	root := c.Root
	in := func(p string) string { return filepath.Join(root, p) }
	if err := unix.Mount("tmpfs", root, "tmpfs", unix.MS_NOSUID|unix.MS_NODEV, "mode=0755,size=16m"); err != nil {
		return fmt.Errorf("mount of the root: %w", err)
	}
	resolv := c.resolvConf()
	for _, d := range systemDirs {
		if t, err := os.Readlink(d); err == nil {
			if err := os.Symlink(t, in(d)); err != nil {
				return err
			}
			continue
		}
		if _, err := os.Stat(d); err != nil {
			continue
		}
		if err := bind(d, in(d), attrReadOnly); err != nil {
			return err
		}
	}
	// The configuration of the daemon contains its private key.
	if _, err := os.Stat(in(config.ConfDir)); err == nil {
		if err := unix.Mount("tmpfs", in(config.ConfDir), "tmpfs", unix.MS_NOSUID|unix.MS_NODEV|unix.MS_RDONLY, "mode=0755"); err != nil {
			return err
		}
	}
	if err := c.etc(in, resolv); err != nil {
		return err
	}
	for _, p := range c.Spec.ReadOnly {
		if err := bind(p, in(p), attrReadOnly); err != nil {
			return fmt.Errorf("read_only: %w", err)
		}
	}
	for _, p := range c.Spec.Writable {
		if err := bind(p, in(p), attrBase); err != nil {
			return fmt.Errorf("writable: %w", err)
		}
	}
	for source, target := range map[string]string{c.Workspace: WorkspaceDir, c.Home: HomeDir, c.Tmp: "/tmp"} {
		if err := bind(source, in(target), attrBase); err != nil {
			return err
		}
	}
	if err := bind(c.Tmp, in("/var/tmp"), attrBase); err != nil {
		return err
	}
	if err := bind(c.Secrets, in(SecretsDir), attrReadOnly|unix.MOUNT_ATTR_NOEXEC); err != nil {
		return err
	}
	if err := c.devices(in); err != nil {
		return err
	}
	if err := os.Mkdir(in("/proc"), 0555); err != nil {
		return err
	}
	const flags = unix.MS_NOSUID | unix.MS_NODEV | unix.MS_NOEXEC
	if err := unix.Mount("proc", in("/proc"), "proc", flags, ""); err != nil {
		return fmt.Errorf("mount /proc: %w", err)
	}
	if err := bind(in("/proc/sys"), in("/proc/sys"), attrReadOnly); err != nil {
		return err
	}

	// The new root replaces the old one, that is no longer reachable.
	if err := os.Chdir(root); err != nil {
		return err
	}
	if err := unix.PivotRoot(".", "."); err != nil {
		return fmt.Errorf("pivot_root: %w", err)
	}
	if err := unix.Unmount(".", unix.MNT_DETACH); err != nil {
		return fmt.Errorf("umount of the old root: %w", err)
	}
	if err := os.Chdir("/"); err != nil {
		return err
	}
	return unix.MountSetattr(unix.AT_FDCWD, "/", 0, &unix.MountAttr{Attr_set: attrReadOnly})
}

// resolvConf returns the content of resolv.conf for the network.
func (c *Command) resolvConf() []byte {
	file := "/etc/resolv.conf"
	if n, ok := strings.CutPrefix(c.Spec.Network, NetnsPrefix); ok {
		// The convention of ip netns exec.
		if f := filepath.Join("/etc/netns", n, "resolv.conf"); fileExists(f) {
			file = f
		}
	}
	data, _ := os.ReadFile(file)
	return data
}

func fileExists(p string) bool { _, err := os.Stat(p); return err == nil }

// etc replaces the files of /etc that depend on the user and on the network.
func (c *Command) etc(in func(string) string, resolv []byte) error {
	const dir = "/run/pawaanpu"
	if err := os.MkdirAll(in(dir), 0755); err != nil {
		return err
	}
	passwd, _ := os.ReadFile("/etc/passwd")
	group, _ := os.ReadFile("/etc/group")
	line := func(b []byte, l string) []byte {
		if len(b) > 0 && b[len(b)-1] != '\n' {
			b = append(b, '\n')
		}
		return append(b, l...)
	}
	files := map[string][]byte{
		"/etc/passwd": line(passwd, fmt.Sprintf("%s:x:%d:%d::%s:/bin/sh\n", UserName, c.Spec.UID, c.GID, HomeDir)),
		"/etc/group":  line(group, fmt.Sprintf("%s:x:%d:\n", UserName, c.GID)),
	}
	if len(resolv) > 0 {
		files["/etc/resolv.conf"] = resolv
	}
	for name, content := range files {
		// i.e. /etc/resolv.conf of systemd is a link to a file under /run.
		if t, err := os.Readlink(name); err == nil {
			if !filepath.IsAbs(t) {
				t = filepath.Join(filepath.Dir(name), t)
			}
			if name = t; !fileExists(in(name)) {
				if err := os.MkdirAll(filepath.Dir(in(name)), 0755); err != nil {
					continue // Optional: it's under a directory of the system.
				}
				if err := os.WriteFile(in(name), content, 0644); err != nil {
					return err
				}
				continue
			}
		}
		if !fileExists(in(name)) {
			continue
		}
		tmp := in(filepath.Join(dir, filepath.Base(name)))
		if err := os.WriteFile(tmp, content, 0644); err != nil {
			return err
		}
		if err := bind(tmp, in(name), attrReadOnly); err != nil {
			return err
		}
	}
	return nil
}

// deviceNodes returns the devices of the machine available to the commands.
func (c *Command) deviceNodes() map[string]string {
	nodes := map[string]string{}
	for _, d := range []string{"null", "zero", "full", "random", "urandom", "tty"} {
		nodes["/dev/"+d] = "/dev/" + d
	}
	if c.TTY {
		if t, err := os.Readlink("/proc/self/fd/0"); err == nil && fileExists(t) {
			nodes[t] = "/dev/console"
		}
	}
	return nodes
}

func (c *Command) devices(in func(string) string) error {
	if err := os.Mkdir(in("/dev"), 0755); err != nil {
		return err
	}
	return c.mountDev(in("/dev"), func() error {
		for source, target := range c.deviceNodes() {
			// Without nodev, that disables the device.
			if err := bind(source, in(target), unix.MOUNT_ATTR_NOSUID|unix.MOUNT_ATTR_NOEXEC); err != nil {
				return err
			}
		}
		return nil
	})
}

func (c *Command) mountDev(dev string, nodes func() error) error {
	if err := unix.Mount("tmpfs", dev, "tmpfs", unix.MS_NOSUID|unix.MS_NOEXEC, "mode=0755,size=64k"); err != nil {
		return err
	}
	if err := nodes(); err != nil {
		return err
	}
	for _, d := range []string{"/pts", "/shm"} {
		if err := os.Mkdir(dev+d, 0755); err != nil {
			return err
		}
	}
	if err := unix.Mount("devpts", dev+"/pts", "devpts", unix.MS_NOSUID|unix.MS_NOEXEC, "newinstance,ptmxmode=0666,mode=0620"); err != nil {
		return fmt.Errorf("mount /dev/pts: %w", err)
	}
	if err := unix.Mount("tmpfs", dev+"/shm", "tmpfs", unix.MS_NOSUID|unix.MS_NODEV|unix.MS_NOEXEC, "mode=1777,size=256m"); err != nil {
		return err
	}
	for name, target := range map[string]string{"ptmx": "pts/ptmx", "fd": "/proc/self/fd", "stdin": "/proc/self/fd/0",
		"stdout": "/proc/self/fd/1", "stderr": "/proc/self/fd/2"} {
		if err := os.Symlink(target, dev+"/"+name); err != nil {
			return err
		}
	}
	return unix.MountSetattr(unix.AT_FDCWD, dev, 0, &unix.MountAttr{Attr_set: unix.MOUNT_ATTR_RDONLY})
}
