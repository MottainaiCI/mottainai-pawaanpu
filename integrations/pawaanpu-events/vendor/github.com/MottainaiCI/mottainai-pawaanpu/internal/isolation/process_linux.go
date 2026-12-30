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
	"os/exec"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const startTimeout = 30 * time.Second

// Process is the parent side of an isolated command.
type Process struct {
	command  *Command
	in, out  *os.File // Ends of the daemon.
	children []*os.File
	dec      *json.Decoder
}

// Prepare configures cmd, that must have only the standard streams and the
// attributes of the session. netns is nil for the network of the host, root is
// nil without a rootfs.
func Prepare(cmd *exec.Cmd, c *Command, netns, root *os.File) (*Process, error) {
	cr, cw, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	sr, sw, err := os.Pipe()
	if err != nil {
		cr.Close()
		cw.Close()
		return nil, err
	}
	// The variables of the client are only for the command, not for the init.
	cmd.Path, cmd.Args, cmd.Dir, cmd.Env = "/proc/self/exe", []string{initName}, "/", []string{"GOMAXPROCS=1"}
	cmd.ExtraFiles = []*os.File{cr, sw}
	if netns != nil {
		cmd.ExtraFiles = append(cmd.ExtraFiles, netns)
	}
	if root != nil {
		c.RootFD = 3 + len(cmd.ExtraFiles)
		cmd.ExtraFiles = append(cmd.ExtraFiles, root)
	}
	cmd.SysProcAttr.Credential = nil
	cmd.SysProcAttr.Cloneflags = unix.CLONE_NEWNS | unix.CLONE_NEWPID | unix.CLONE_NEWIPC | unix.CLONE_NEWUTS
	return &Process{command: c, in: cw, out: sr, children: []*os.File{cr, sw}, dec: json.NewDecoder(sr)}, nil
}

// Started sends the command and waits for its start.
func (p *Process) Started() error {
	p.closeChildren()
	deadline := time.Now().Add(startTimeout)
	_ = p.in.SetDeadline(deadline)
	_ = p.out.SetDeadline(deadline)
	werr := json.NewEncoder(p.in).Encode(p.command)
	p.in.Close()
	var m message
	if err := p.dec.Decode(&m); err != nil {
		if werr != nil {
			err = werr
		}
		return fmt.Errorf("the isolation isn't started (are the limits of memory and processes too low?): %w", err)
	}
	if m.Error != "" {
		return errors.New(m.Error)
	}
	_ = p.out.SetDeadline(time.Time{})
	return nil
}

func (p *Process) closeChildren() {
	for _, f := range p.children {
		f.Close()
	}
	p.children = nil
}

// Close releases the pipes.
func (p *Process) Close() {
	p.closeChildren()
	p.in.Close()
	p.out.Close()
}

// Status returns the state of the command after the end of the init. ok is false
// if the init was killed.
func (p *Process) Status() (ws syscall.WaitStatus, ok bool) {
	_ = p.out.SetDeadline(time.Now().Add(time.Second))
	var m message
	if err := p.dec.Decode(&m); err != nil || m.Status == nil {
		return 0, false
	}
	return syscall.WaitStatus(*m.Status), true
}

// mapped verifies that a range of ids exists in the user namespace.
func mapped(m string, start, end uint64) bool {
	for l := range strings.Lines(m) {
		var inside, outside, count uint64
		if n, _ := fmt.Sscan(l, &inside, &outside, &count); n == 3 && start >= inside && end <= inside+count {
			return true
		}
	}
	return false
}

// ProbeUsers verifies that a range of users exists on this machine.
func ProbeUsers(start, count uint32) error {
	for _, f := range []string{"uid_map", "gid_map"} {
		m, err := os.ReadFile("/proc/self/" + f)
		if err != nil {
			return err
		}
		if !mapped(string(m), uint64(start), uint64(start)+uint64(count)) {
			return fmt.Errorf("the users from %d to %d don't exist in this container (%s): change execution.isolation_uid_start and the number of users",
				start, uint64(start)+uint64(count)-1, f)
		}
	}
	return nil
}

// Probe verifies that the isolation is available, with a command that does
// nothing: the features depend on the kernel, on its configuration and on the
// permissions of the container, if any.
func Probe(runtimeDir string, uidStart, uidCount uint32) error {
	if os.Geteuid() != 0 {
		return errors.New("the daemon must be executed by root")
	}
	if err := ProbeUsers(uidStart, uidCount); err != nil {
		return err
	}
	root := RootDir(runtimeDir)
	if err := os.MkdirAll(root, 0700); err != nil {
		return err
	}
	dir, err := os.MkdirTemp(runtimeDir, "probe")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	netns, err := newNetns(nil)
	if err != nil {
		return err
	}
	defer netns.Close()
	cmd := &exec.Cmd{SysProcAttr: &syscall.SysProcAttr{Setsid: true}}
	p, err := Prepare(cmd, &Command{Spec: &Spec{Network: "none", Sandbox: true, UID: 65534}, Root: root,
		Workspace: dir, Tmp: dir, Home: dir, Secrets: dir, GID: 65534, Args: []string{"/proc/self/exe"}, Dir: ".", Probe: true}, netns, nil)
	if err != nil {
		return err
	}
	defer p.Close()
	if err := cmd.Start(); err != nil {
		return err
	}
	err = p.Started()
	_ = cmd.Process.Kill()
	_ = cmd.Wait()
	return err
}
