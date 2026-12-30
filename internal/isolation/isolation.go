/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

// Package isolation executes the commands of a workspace with their own view of
// the machine: files, processes, network and system calls.
//
// The daemon executes itself again (see init): this process prepares the
// mounts, starts the command without privileges and remains as the init of
// the PID namespace.
package isolation

import (
	"net"
	"path/filepath"
	"strings"

	"github.com/MottainaiCI/mottainai-pawaanpu/internal/config"
)

// Paths and user visible from the commands.
const (
	WorkspaceDir = "/workspace"
	HomeDir      = "/home/pawaanpu"
	SecretsDir   = "/run/secrets"
	UserName     = "pawaanpu"
)

// NetnsPrefix is the prefix of the networks prepared by the administrator.
const NetnsPrefix = "netns:"

// Spec is the isolation of a workspace. It's defined on the creation and stored
// with the workspace, so a change of the configuration or another listener
// can't modify it.
type Spec struct {
	Profile      string   `json:"profile"`
	Sandbox      bool     `json:"sandbox"` // False: only the limits.
	UID          uint32   `json:"uid,omitempty"`
	Network      string   `json:"network"` // none, proxy, host or netns:<name>
	ProxyAllow   []string `json:"proxy_allow,omitempty"`
	ProxyPrivate []string `json:"proxy_private,omitempty"`
	ReadOnly     []string `json:"read_only,omitempty"`
	Writable     []string `json:"writable,omitempty"`
	Memory       uint64   `json:"memory,omitempty"`
	CPUMillis    uint32   `json:"cpu_millis,omitempty"`
	Pids         uint32   `json:"pids,omitempty"`
	// Definition identifies the content of the profile on the creation.
	Definition string `json:"definition,omitempty"`

	// With a rootfs the commands are in a user namespace with the ids from
	// Base, and UID is that of the command on the machine.
	Rootfs string `json:"rootfs,omitempty"`
	Root   bool   `json:"root,omitempty"`
	Arch   string `json:"arch,omitempty"` // As GOARCH.
	Base   uint32 `json:"base,omitempty"`
}

// InitTasks are the threads of the init of the isolation, that are in the cgroup
// of the execution with those of the command.
const InitTasks = 16

// RootfsIDs is the number of users of a workspace with a rootfs.
const RootfsIDs = config.RootfsIDs

// rootfsUser is the user of the commands on a rootfs without the option root.
const rootfsUser = 1000

// SetBase defines the users of a workspace with a rootfs.
func (s *Spec) SetBase(base uint32) {
	s.Base, s.UID = base, base
	if !s.Root {
		s.UID += rootfsUser
	}
}

// NewSpec converts a profile, already validated.
func NewSpec(name string, p *config.IsolationProfile) *Spec {
	return &Spec{Profile: name, Sandbox: p.Mode == config.IsolationWorkspace, Network: p.Network,
		ProxyAllow: p.Proxy.Allow, ProxyPrivate: p.Proxy.AllowPrivate, ReadOnly: p.ReadOnly, Writable: p.Writable,
		Rootfs: p.Rootfs, Root: p.Root, Arch: p.Arch,
		Memory: uint64(p.Limits.Memory), CPUMillis: p.Limits.CPUMillis, Pids: p.Limits.Pids}
}

// Mode returns the value of the option mode.
func (s *Spec) Mode() string {
	if s.Sandbox {
		return config.IsolationWorkspace
	}
	return config.IsolationNone
}

// ProxyEnv returns the variables for the clients of the proxy.
func (s *Spec) ProxyEnv() map[string]string {
	if !s.Sandbox || s.Network != "proxy" {
		return nil
	}
	ans, url := map[string]string{}, "http://"+proxyAddress
	for _, k := range []string{"http_proxy", "https_proxy"} {
		ans[k], ans[strings.ToUpper(k)] = url, url
	}
	ans["no_proxy"] = "localhost,127.0.0.1,::1"
	ans["NO_PROXY"] = ans["no_proxy"]
	return ans
}

const proxyPort = "3128"

var proxyAddress = net.JoinHostPort("127.0.0.1", proxyPort)

// Command is what the init of the namespace executes.
type Command struct {
	Spec      *Spec
	Root      string // Mount point for the new root.
	Workspace string // Directories of the host.
	Tmp, Home string
	Secrets   string
	GID       uint32
	Groups    []uint32
	Args      []string
	Env       []string
	Dir       string // Relative to the workspace.
	TTY       bool
	RootFD    int    // Overlay, with a rootfs.
	Qemu      string // Interpreter of the programs of another architecture.
	Probe     bool   // Verify only the preparation.
}

func (c *Command) path() string {
	for _, e := range c.Env {
		if p, ok := strings.CutPrefix(e, "PATH="); ok {
			return p
		}
	}
	return ""
}

func (c *Command) dir() string { return filepath.Join(WorkspaceDir, c.Dir) }

// message is sent by the init on the status pipe: the first one is the result
// of the start and the second one the state of the command.
type message struct {
	Error  string `json:"error,omitempty"`
	Status *int   `json:"status,omitempty"` // syscall.WaitStatus
}

// RootDir is the mount point of the root of the commands. Everything is mounted
// in their namespace: on the machine it's always empty.
func RootDir(runtimeDir string) string { return filepath.Join(runtimeDir, "isolation") }
