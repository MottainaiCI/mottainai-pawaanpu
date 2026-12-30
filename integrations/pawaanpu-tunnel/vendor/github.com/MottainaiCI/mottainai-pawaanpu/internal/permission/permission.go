/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

// Package permission contains the permissions of the policies. A permission
// is <resource>.<action>; the patterns admit <resource>.* and *.
package permission

import (
	"fmt"
	"slices"
	"strings"
)

// Permission is an authorized group of operations.
type Permission string

const (
	RuntimeRead       Permission = "runtime.read"
	RuntimeLogs       Permission = "runtime.logs"
	SessionList       Permission = "session.list"
	WorkspaceCreate   Permission = "workspace.create"
	WorkspaceRead     Permission = "workspace.read"
	WorkspaceUpdate   Permission = "workspace.update"
	WorkspaceDestroy  Permission = "workspace.destroy"
	ExecutionStart    Permission = "execution.start"
	ExecutionRead     Permission = "execution.read"
	ExecutionCancel   Permission = "execution.cancel"
	ExecutionSignal   Permission = "execution.signal"
	ExecutionLogs     Permission = "execution.logs"
	ExecutionAttach   Permission = "execution.attach"
	FilesystemRead    Permission = "filesystem.read"
	FilesystemWrite   Permission = "filesystem.write"
	ArchiveUpload     Permission = "archive.upload"
	ArchiveFetch      Permission = "archive.fetch"
	SecretsInject     Permission = "secrets.inject"
	SecretsAttach     Permission = "secrets.attach"
	SecretsRead       Permission = "secrets.read"
	SecretsRevoke     Permission = "secrets.revoke"
	EventsSubscribe   Permission = "events.subscribe"
	IsolationRead     Permission = "isolation.read"
	IsolationRootfs   Permission = "isolation.rootfs"
	IsolationWrite    Permission = "isolation.write"
	IsolationDrain    Permission = "isolation.drain"
	permissionsNumber            = 26
)

// All contains all the permissions, sorted by resource.
var All = [permissionsNumber]Permission{RuntimeRead, RuntimeLogs, SessionList,
	WorkspaceCreate, WorkspaceRead, WorkspaceUpdate, WorkspaceDestroy,
	ExecutionStart, ExecutionRead, ExecutionCancel, ExecutionSignal, ExecutionLogs, ExecutionAttach,
	FilesystemRead, FilesystemWrite, ArchiveUpload, ArchiveFetch,
	SecretsInject, SecretsAttach, SecretsRead, SecretsRevoke, EventsSubscribe,
	IsolationRead, IsolationRootfs, IsolationWrite, IsolationDrain}

// explicit contains the permissions not included by *: they modify what the
// other clients execute.
var explicit = map[Permission]bool{IsolationRootfs: true, IsolationWrite: true, IsolationDrain: true}

// Set contains the permissions of a client.
type Set struct {
	items []Permission
	full  bool
}

// Full returns the set of the clients without a policy: all the operations on
// their resources.
func Full() *Set {
	s := &Set{full: true}
	for _, p := range All {
		if !explicit[p] {
			s.items = append(s.items, p)
		}
	}
	return s
}

// Administrator returns the set of an administrator: all the permissions if it
// hasn't a policy.
func (s *Set) Administrator() *Set {
	if s == nil || !s.full {
		return s
	}
	return &Set{items: All[:], full: true}
}

func expand(patterns []string, deny bool) ([]Permission, error) {
	ans := []Permission{}
	for _, p := range patterns {
		found := false
		for _, i := range All {
			resource, _, _ := strings.Cut(string(i), ".")
			if p == "*" && (deny || !explicit[i]) || p == string(i) || p == resource+".*" {
				ans, found = append(ans, i), true
			}
		}
		if !found {
			return nil, fmt.Errorf("unknown permission %q", p)
		}
	}
	return ans, nil
}

// New creates the set of a policy: only what is allowed and not denied. A
// pattern that doesn't match any permission is an error.
func New(allow, deny []string) (*Set, error) {
	a, err := expand(allow, false)
	if err != nil {
		return nil, err
	}
	d, err := expand(deny, true)
	if err != nil {
		return nil, err
	}
	s := &Set{}
	for _, p := range All {
		if slices.Contains(a, p) && !slices.Contains(d, p) {
			s.items = append(s.items, p)
		}
	}
	return s, nil
}

// Has returns true if the permission is granted. A nil set grants nothing.
func (s *Set) Has(p Permission) bool { return s != nil && slices.Contains(s.items, p) }

// Names returns the permissions granted.
func (s *Set) Names() []string {
	ans := []string{}
	if s != nil {
		for _, p := range s.items {
			ans = append(ans, string(p))
		}
	}
	return ans
}
