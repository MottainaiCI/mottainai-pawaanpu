/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package security

import (
	"fmt"
	"os"
	"os/user"
	"strconv"
	"strings"
	"syscall"
)

// RunAs is the user of the processes and the owner of the files of the
// workspaces.
type RunAs struct {
	UID, GID uint32
	Groups   []uint32
	Name     string
	Home     string
	// Switch is true if the daemon is root and must change the user.
	Switch bool
}

// Credential returns nil if the process has the same user of the daemon.
func (r *RunAs) Credential() *syscall.Credential {
	if !r.Switch {
		return nil
	}
	return &syscall.Credential{Uid: r.UID, Gid: r.GID, Groups: r.Groups}
}

// Privileged returns true if the daemon can use another user for the processes.
func Privileged() bool { return os.Geteuid() == 0 }

// ResolveRunAs returns the user of the processes. If the daemon isn't root
// they have the same user of the daemon.
func ResolveRunAs(spec string, allowRoot bool) (*RunAs, error) {
	if !Privileged() {
		ans := &RunAs{UID: uint32(os.Geteuid()), GID: uint32(os.Getegid()), Home: "/"}
		if u, err := user.LookupId(strconv.Itoa(os.Geteuid())); err == nil {
			ans.Name, ans.Home = u.Username, u.HomeDir
		}
		return ans, nil
	}
	if spec == "" && allowRoot {
		spec = "0:0"
	}
	uid, gid, groups, u, err := LookupUser(spec)
	if err != nil {
		return nil, fmt.Errorf("execution.user %q: %w (the daemon is root: define an existing user)", spec, err)
	}
	if uid == 0 && !allowRoot {
		return nil, fmt.Errorf("execution.user is root but execution.allow_root is false")
	}
	ans := &RunAs{UID: uid, GID: gid, Groups: groups, Name: spec, Home: "/", Switch: true}
	if u != nil {
		ans.Name, ans.Home = u.Username, u.HomeDir
	}
	return ans, nil
}

// LookupUser resolves user[:group], by name or numeric.
func LookupUser(spec string) (uid, gid uint32, groups []uint32, u *user.User, err error) {
	name, group, hasGroup := strings.Cut(spec, ":")
	if name == "" {
		return 0, 0, nil, nil, fmt.Errorf("user not defined")
	}
	if u, err = user.Lookup(name); err != nil {
		if u, err = user.LookupId(name); err != nil {
			u = nil
		}
	}
	id := name
	if u != nil {
		id = u.Uid
	}
	n, perr := strconv.ParseUint(id, 10, 32)
	if perr != nil {
		return 0, 0, nil, nil, fmt.Errorf("unknown user")
	}
	uid, gid = uint32(n), uint32(n)
	if u != nil {
		if n, perr = strconv.ParseUint(u.Gid, 10, 32); perr == nil {
			gid = uint32(n)
		}
		if ids, gerr := u.GroupIds(); gerr == nil && !hasGroup {
			for _, g := range ids {
				if n, perr := strconv.ParseUint(g, 10, 32); perr == nil {
					groups = append(groups, uint32(n))
				}
			}
		}
	}
	if hasGroup {
		if g, gerr := user.LookupGroup(group); gerr == nil {
			group = g.Gid
		}
		if n, perr = strconv.ParseUint(group, 10, 32); perr != nil {
			return 0, 0, nil, nil, fmt.Errorf("unknown group %q", group)
		}
		gid = uint32(n)
	}
	return uid, gid, groups, u, nil
}
