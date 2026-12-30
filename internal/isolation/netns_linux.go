//go:build linux && (amd64 || arm64)

/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package isolation

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"

	"golang.org/x/sys/unix"
)

// newNetns creates a network with only the loopback and executes f in it. The
// network exists until the file is closed and its processes are finished.
func newNetns(f func() error) (*os.File, error) {
	type result struct {
		file *os.File
		err  error
	}
	c := make(chan result)
	go func() {
		// Never unlocked: the thread ends with the goroutine.
		runtime.LockOSThread()
		var r result
		defer func() { c <- r }()
		if r.err = unix.Unshare(unix.CLONE_NEWNET); r.err != nil {
			return
		}
		if r.err = loopbackUp(); r.err != nil {
			return
		}
		if f != nil {
			if r.err = f(); r.err != nil {
				return
			}
		}
		r.file, r.err = os.Open("/proc/thread-self/ns/net")
	}()
	r := <-c
	if r.err != nil {
		return nil, fmt.Errorf("error on create the network: %w", r.err)
	}
	return r.file, nil
}

func loopbackUp() error {
	s, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(s)
	r, err := unix.NewIfreq("lo")
	if err != nil {
		return err
	}
	if err := unix.IoctlIfreq(s, unix.SIOCGIFFLAGS, r); err != nil {
		return err
	}
	r.SetUint16(r.Uint16() | unix.IFF_UP)
	return unix.IoctlIfreq(s, unix.SIOCSIFFLAGS, r)
}

// openNetns opens a network created with ip netns.
func openNetns(name string) (*os.File, error) {
	f, err := os.Open(filepath.Join("/run/netns", name))
	if err != nil {
		return nil, fmt.Errorf("network %s not available: %w", name, err)
	}
	// The file is empty and not mounted after an interrupted ip netns.
	if t, err := unix.IoctlRetInt(int(f.Fd()), unix.NS_GET_NSTYPE); err != nil || t != unix.CLONE_NEWNET {
		f.Close()
		return nil, fmt.Errorf("network %s not available: it isn't a network namespace", name)
	}
	return f, nil
}
