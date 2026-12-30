//go:build linux && (amd64 || arm64)

/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package isolation

import (
	"fmt"
	"runtime"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	seccompAllow   = 0x7fff0000
	seccompErrno   = 0x00050000
	seccompKill    = 0x80000000
	seccompSetMode = 1       // SECCOMP_SET_MODE_FILTER
	newUser        = 1 << 28 // CLONE_NEWUSER
	x32Bit         = 0x40000000
)

// denied are the system calls refused: they aren't needed by a build and they
// extend the surface of the kernel, or they avoid the other restrictions
// (io_uring opens sockets without the system call socket).
var denied = []uint32{
	unix.SYS_UNSHARE, unix.SYS_SETNS, unix.SYS_MOUNT, unix.SYS_UMOUNT2, unix.SYS_PIVOT_ROOT, unix.SYS_MOUNT_SETATTR,
	unix.SYS_OPEN_TREE, unix.SYS_MOVE_MOUNT, unix.SYS_FSOPEN, unix.SYS_FSCONFIG, unix.SYS_FSMOUNT, unix.SYS_FSPICK,
	unix.SYS_BPF, unix.SYS_PERF_EVENT_OPEN, unix.SYS_USERFAULTFD, unix.SYS_OPEN_BY_HANDLE_AT,
	unix.SYS_KEYCTL, unix.SYS_ADD_KEY, unix.SYS_REQUEST_KEY,
	unix.SYS_KEXEC_LOAD, unix.SYS_KEXEC_FILE_LOAD, unix.SYS_INIT_MODULE, unix.SYS_FINIT_MODULE, unix.SYS_DELETE_MODULE,
	unix.SYS_REBOOT, unix.SYS_SWAPON, unix.SYS_SWAPOFF, unix.SYS_ACCT,
}

// notImplemented are the system calls with a fallback in the libraries.
var notImplemented = []uint32{
	// The flags of clone3 are in memory: they can't be verified.
	unix.SYS_CLONE3, unix.SYS_IO_URING_SETUP, unix.SYS_IO_URING_ENTER, unix.SYS_IO_URING_REGISTER,
}

// filter returns the program. i386 admits also the programs of 32 bits.
func filter(i386 bool) []unix.SockFilter {
	const (
		load = unix.BPF_LD | unix.BPF_W | unix.BPF_ABS
		eq   = unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K
		ge   = unix.BPF_JMP | unix.BPF_JGE | unix.BPF_K
		set  = unix.BPF_JMP | unix.BPF_JSET | unix.BPF_K
		ret  = unix.BPF_RET | unix.BPF_K
		// Offsets of struct seccomp_data, little endian.
		nr, archOffset, arg0 = 0, 4, 16
	)
	stmt := func(code uint16, k uint32) unix.SockFilter { return unix.SockFilter{Code: code, K: k} }
	jump := func(code uint16, k uint32, t, f uint8) unix.SockFilter {
		return unix.SockFilter{Code: code, K: k, Jt: t, Jf: f}
	}
	errno := func(e unix.Errno) uint32 { return seccompErrno | uint32(e) }
	// rules always returns, so the next architecture is after it.
	rules := func(arch uint32, denied, notImplemented []uint32, socket, clone uint32) []unix.SockFilter {
		r := []unix.SockFilter{stmt(load, nr)}
		if arch == unix.AUDIT_ARCH_X86_64 {
			r = append(r, jump(ge, x32Bit, 0, 1), stmt(ret, errno(unix.ENOSYS)))
		}
		for _, n := range denied {
			r = append(r, jump(eq, n, 0, 1), stmt(ret, errno(unix.EPERM)))
		}
		for _, n := range notImplemented {
			r = append(r, jump(eq, n, 0, 1), stmt(ret, errno(unix.ENOSYS)))
		}
		r = append(r,
			// The network namespace could not separate vsock, that reaches the
			// host of the virtual machine and the daemon.
			jump(eq, socket, 0, 4), stmt(load, arg0),
			jump(eq, unix.AF_VSOCK, 0, 1), stmt(ret, errno(unix.EAFNOSUPPORT)), stmt(ret, seccompAllow),
			jump(eq, clone, 0, 3), stmt(load, arg0),
			jump(set, newUser, 0, 1), stmt(ret, errno(unix.EPERM)),
			stmt(ret, seccompAllow))
		return append([]unix.SockFilter{jump(eq, arch, 0, uint8(len(r)))}, r...)
	}
	ans := []unix.SockFilter{stmt(load, archOffset)}
	if runtime.GOARCH == "arm64" {
		ans = append(ans, rules(unix.AUDIT_ARCH_AARCH64, denied, notImplemented, unix.SYS_SOCKET, unix.SYS_CLONE)...)
	} else {
		ans = append(ans, rules(unix.AUDIT_ARCH_X86_64, denied, notImplemented, unix.SYS_SOCKET, unix.SYS_CLONE)...)
		if i386 {
			ans = append(ans, rules(unix.AUDIT_ARCH_I386, deniedI386, notImplementedI386, socketI386, cloneI386)...)
		}
	}
	return append(ans, stmt(ret, seccompKill))
}

// restrict applies to the thread, and so to its children, the restrictions that
// don't depend on the user. keep are the capabilities available after an exec
// of root.
func restrict(keep map[uintptr]bool, i386 bool) error {
	for c := uintptr(0); c <= unix.CAP_LAST_CAP; c++ {
		if keep[c] {
			continue
		}
		if err := unix.Prctl(unix.PR_CAPBSET_DROP, c, 0, 0, 0); err != nil && err != unix.EINVAL {
			return fmt.Errorf("capabilities: %w", err)
		}
	}
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return fmt.Errorf("no_new_privs: %w", err)
	}
	f := filter(i386)
	p := unix.SockFprog{Len: uint16(len(f)), Filter: &f[0]}
	_, _, e := unix.Syscall(unix.SYS_SECCOMP, seccompSetMode, 0, uintptr(unsafe.Pointer(&p)))
	runtime.KeepAlive(f)
	if e != 0 {
		return fmt.Errorf("seccomp: %w", e)
	}
	return nil
}
