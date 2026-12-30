//go:build linux && amd64

/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package isolation

// System calls of the i386 programs, executed by the same kernel: the numbers
// are different.
var deniedI386 = []uint32{
	310, // unshare
	346, // setns
	21,  // mount
	22,  // umount
	52,  // umount2
	217, // pivot_root
	442, // mount_setattr
	428, // open_tree
	429, // move_mount
	430, // fsopen
	431, // fsconfig
	432, // fsmount
	433, // fspick
	357, // bpf
	336, // perf_event_open
	374, // userfaultfd
	342, // open_by_handle_at
	288, // keyctl
	286, // add_key
	287, // request_key
	283, // kexec_load
	128, // init_module
	350, // finit_module
	129, // delete_module
	88,  // reboot
	87,  // swapon
	115, // swapoff
	51,  // acct
}

// socketcall has its arguments in memory: the libraries use socket.
var notImplementedI386 = []uint32{
	435, // clone3
	425, // io_uring_setup
	426, // io_uring_enter
	427, // io_uring_register
	102, // socketcall
}

const (
	socketI386 = 359
	cloneI386  = 120
)
