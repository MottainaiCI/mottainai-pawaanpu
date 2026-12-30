/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package resources

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Limits of an execution, 0 is unlimited.
type Limits struct {
	Memory    uint64
	CPUMillis uint32
	Pids      uint32
}

func (l Limits) Empty() bool { return l == Limits{} }

// Cgroups creates a cgroup (v2) for every workspace and, under it, for every
// execution.
type Cgroups struct {
	parent string

	mu         sync.Mutex
	workspaces map[string]bool
}

// NewCgroups prepares the parent cgroup. With an empty path the cgroups are
// disabled and it returns nil.
func NewCgroups(parent string) (*Cgroups, error) {
	if parent == "" {
		return nil, nil
	}
	parent = filepath.Clean(parent)
	if err := os.MkdirAll(parent, 0755); err != nil {
		return nil, fmt.Errorf("error on create cgroup %s: %w", parent, err)
	}
	// The controllers must be enabled on all the ancestors.
	const root = "/sys/fs/cgroup"
	dir := root
	for _, p := range append([]string{""}, strings.Split(strings.TrimPrefix(parent, root+"/"), "/")...) {
		dir = filepath.Join(dir, p)
		delegate(dir)
	}
	return &Cgroups{parent: parent, workspaces: map[string]bool{}}, nil
}

// delegate enables the controllers for the children.
func delegate(dir string) {
	for _, c := range []string{"+memory", "+cpu", "+pids"} {
		// A missing controller is reported when a limit requires it.
		_ = os.WriteFile(filepath.Join(dir, "cgroup.subtree_control"), []byte(c), 0)
	}
}

// Cgroup is the cgroup of an execution or of a workspace.
type Cgroup struct{ dir string }

// workspace creates the cgroup of a workspace with its limits.
func (c *Cgroups) workspace(name string, l Limits) (*Cgroup, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	g := &Cgroup{dir: filepath.Join(c.parent, name)}
	if c.workspaces[name] {
		return g, nil
	}
	if fi, err := os.Stat(g.dir); err == nil && fi.IsDir() {
		g.RemoveAll() // Left by a daemon killed.
	}
	if err := os.Mkdir(g.dir, 0755); err != nil {
		return nil, err
	}
	if err := g.set(l); err != nil {
		g.Remove()
		return nil, err
	}
	delegate(g.dir)
	c.workspaces[name] = true
	return g, nil
}

// Create creates the cgroup of an execution. wl are the limits of its workspace.
func (c *Cgroups) Create(workspace string, wl Limits, name string, l Limits) (*Cgroup, error) {
	w, err := c.workspace(workspace, wl)
	if err != nil {
		return nil, err
	}
	g := &Cgroup{dir: filepath.Join(w.dir, name)}
	if err := os.Mkdir(g.dir, 0755); err != nil {
		return nil, err
	}
	if err := g.set(l); err != nil {
		g.Remove()
		return nil, err
	}
	return g, nil
}

// Destroy kills what remains of a workspace and removes its cgroup.
func (c *Cgroups) Destroy(workspace string) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.workspaces[workspace] {
		(&Cgroup{dir: filepath.Join(c.parent, workspace)}).RemoveAll()
		delete(c.workspaces, workspace)
	}
}

// Close removes the cgroups of all the workspaces.
func (c *Cgroups) Close() {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for w := range c.workspaces {
		(&Cgroup{dir: filepath.Join(c.parent, w)}).RemoveAll()
		delete(c.workspaces, w)
	}
}

// Usage returns the resources in use by a workspace, zero if not available.
func (c *Cgroups) Usage(workspace string) (memory, cpuMicros, pids uint64) {
	if c == nil {
		return
	}
	g := &Cgroup{dir: filepath.Join(c.parent, workspace)}
	value := func(f string) uint64 {
		b, _ := os.ReadFile(filepath.Join(g.dir, f))
		n, _ := strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64)
		return n
	}
	return value("memory.current"), g.counter("cpu.stat", "usage_usec"), value("pids.current")
}

func (g *Cgroup) set(l Limits) error {
	set := map[string]string{}
	if l.Memory > 0 {
		set["memory.max"] = strconv.FormatUint(l.Memory, 10)
	}
	if l.CPUMillis > 0 {
		set["cpu.max"] = fmt.Sprintf("%d 100000", uint64(l.CPUMillis)*100)
	}
	if l.Pids > 0 {
		set["pids.max"] = strconv.FormatUint(uint64(l.Pids), 10)
	}
	for f, v := range set {
		if err := os.WriteFile(filepath.Join(g.dir, f), []byte(v), 0); err != nil {
			return fmt.Errorf("limit %s not available: %w", f, err)
		}
	}
	return nil
}

// Open returns the directory to use with SysProcAttr.CgroupFD.
func (g *Cgroup) Open() (*os.File, error) { return os.Open(g.dir) }

// Kill kills all the processes, also those that left the process group.
func (g *Cgroup) Kill() error {
	return os.WriteFile(filepath.Join(g.dir, "cgroup.kill"), []byte("1"), 0)
}

// LimitEvents returns the number of the oom kills and of the forks refused.
func (g *Cgroup) LimitEvents() (oom, pids uint64) {
	return g.counter("memory.events", "oom_kill"), g.counter("pids.events", "max")
}

func (g *Cgroup) counter(file, key string) uint64 {
	f, err := os.Open(filepath.Join(g.dir, file))
	if err != nil {
		return 0
	}
	defer f.Close()
	for s := bufio.NewScanner(f); s.Scan(); {
		if k, v, ok := strings.Cut(s.Text(), " "); ok && k == key {
			n, _ := strconv.ParseUint(v, 10, 64)
			return n
		}
	}
	return 0
}

// Remove deletes the cgroup. It waits the end of the processes killed.
func (g *Cgroup) Remove() {
	for i := 0; i < 50; i++ {
		if err := os.Remove(g.dir); err == nil || os.IsNotExist(err) {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// RemoveAll kills the processes and removes also the children.
func (g *Cgroup) RemoveAll() {
	_ = g.Kill()
	entries, _ := os.ReadDir(g.dir)
	for _, e := range entries {
		if e.IsDir() {
			(&Cgroup{dir: filepath.Join(g.dir, e.Name())}).Remove()
		}
	}
	g.Remove()
}
