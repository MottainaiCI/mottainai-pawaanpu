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
	"path/filepath"
	"runtime"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// A workspace with a rootfs has its overlay: the rootfs, read-only and shared,
// is the lower layer and the changes are in the directory of the workspace. It's
// mounted once, in a mount namespace that contains only it, because the same
// upper layer can't be mounted more times.
//
// The commands are in a user namespace, where the root of the workspace is a
// user without privileges of the machine. The files of the rootfs are shown
// with the ids of the workspace by an idmapped mount.

const (
	usernsName = "pawaanpu-userns" // Process that maintains a user namespace.
	execName   = "pawaanpu-exec"   // Last step before the command.
	qemuPath   = "/run/pawaanpu/qemu"
)

func idMap(base uint32) []syscall.SysProcIDMap {
	return []syscall.SysProcIDMap{{ContainerID: 0, HostID: int(base), Size: RootfsIDs}}
}

// newUserns returns a user namespace with the ids of a workspace.
func newUserns(base uint32) (*os.File, error) {
	cmd := &exec.Cmd{Path: "/proc/self/exe", Args: []string{usernsName}, Env: []string{"GOMAXPROCS=1"},
		SysProcAttr: &syscall.SysProcAttr{Cloneflags: unix.CLONE_NEWUSER, UidMappings: idMap(base), GidMappings: idMap(base)}}
	in, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		in.Close()
		return nil, fmt.Errorf("user namespace: %w", err)
	}
	f, err := os.Open(fmt.Sprintf("/proc/%d/ns/user", cmd.Process.Pid))
	in.Close()
	_ = cmd.Wait()
	return f, err
}

// onThread executes f on a thread that isn't reused, so its namespaces can be
// changed.
func onThread(f func() (*os.File, error)) (*os.File, error) {
	type result struct {
		file *os.File
		err  error
	}
	c := make(chan result)
	go func() {
		runtime.LockOSThread() // Never unlocked: the thread ends with the goroutine.
		if unix.Gettid() == os.Getpid() {
			// The main thread never ends and /proc/self shows its
			// namespaces: it waits another one.
			file, err := onThread(f)
			runtime.UnlockOSThread()
			c <- result{file, err}
			return
		}
		file, err := f()
		c <- result{file, err}
	}()
	r := <-c
	return r.file, r.err
}

// mountRoot mounts the overlay and returns its mount namespace. dir is a private
// directory of the workspace.
func mountRoot(s *Spec, dir string) (*os.File, error) {
	userns, err := newUserns(s.Base)
	if err != nil {
		return nil, err
	}
	defer userns.Close()
	for _, d := range []string{"lower", "upper", "work", "root"} {
		if err := os.Mkdir(filepath.Join(dir, d), 0755); err != nil && !os.IsExist(err) {
			return nil, err
		}
	}
	// The root directory is that of the upper layer.
	if err := os.Chown(filepath.Join(dir, "upper"), int(s.Base), int(s.Base)); err != nil {
		return nil, err
	}
	return onThread(func() (*os.File, error) {
		if err := unix.Unshare(unix.CLONE_NEWNS | unix.CLONE_FS); err != nil {
			return nil, err
		}
		if err := unix.Mount("", "/", "", unix.MS_PRIVATE|unix.MS_REC, ""); err != nil {
			return nil, err
		}
		if err := unix.Chdir(dir); err != nil {
			return nil, err
		}
		t, err := unix.OpenTree(unix.AT_FDCWD, s.Rootfs, unix.OPEN_TREE_CLONE|unix.OPEN_TREE_CLOEXEC)
		if err != nil {
			return nil, fmt.Errorf("rootfs %s: %w", s.Rootfs, err)
		}
		defer unix.Close(t)
		err = unix.MountSetattr(t, "", unix.AT_EMPTY_PATH, &unix.MountAttr{
			Attr_set: unix.MOUNT_ATTR_IDMAP | unix.MOUNT_ATTR_RDONLY | unix.MOUNT_ATTR_NODEV, Userns_fd: uint64(userns.Fd())})
		if err != nil {
			return nil, fmt.Errorf("the filesystem of the rootfs %s doesn't support the mapping of the users here "+
				"(in a container it must be mounted by the container): %w", s.Rootfs, err)
		}
		if err := unix.MoveMount(t, "", unix.AT_FDCWD, "lower", unix.MOVE_MOUNT_F_EMPTY_PATH); err != nil {
			return nil, err
		}
		// Relative paths: those of the options can't contain : and ,
		if err := unix.Mount("overlay", "root", "overlay", unix.MS_NODEV|unix.MS_NOSUID, overlayOptions("upper")); err != nil {
			return nil, fmt.Errorf("overlay on agent.state_dir: %w", err)
		}
		// Without the other mounts, that would remain in use.
		if err := unix.Chdir("root"); err != nil {
			return nil, err
		}
		if err := unix.PivotRoot(".", "."); err != nil {
			return nil, err
		}
		if err := unix.Unmount(".", unix.MNT_DETACH); err != nil {
			return nil, err
		}
		return threadMntns() // /proc is no longer reachable from this thread.
	})
}

// overlayOptions returns the options of an overlay with this upper layer. In the
// user namespace of a container the kernel refuses the attributes trusted.*,
// that the overlay needs i.e. to replace a directory of the rootfs: there it
// uses user.overlay.*, that the commands can't write through the overlay.
func overlayOptions(upper string) string {
	const name = "trusted.pawaanpu"
	options := "lowerdir=lower,upperdir=upper,workdir=work"
	if err := unix.Setxattr(upper, name, []byte("y"), 0); errors.Is(err, unix.EPERM) {
		return options + ",userxattr"
	}
	_ = unix.Removexattr(upper, name)
	return options
}

// threadMntns opens the mount namespace of this thread from another one, that
// can use /proc.
func threadMntns() (*os.File, error) {
	tid := unix.Gettid()
	type result struct {
		file *os.File
		err  error
	}
	c := make(chan result)
	go func() {
		f, err := os.Open(fmt.Sprintf("/proc/self/task/%d/ns/mnt", tid))
		c <- result{f, err}
	}()
	r := <-c
	return r.file, r.err
}

// cloneRoot returns a mount of the overlay for a command.
func cloneRoot(mntns *os.File) (*os.File, error) {
	return onThread(func() (*os.File, error) {
		if err := unix.Unshare(unix.CLONE_FS); err != nil {
			return nil, err
		}
		if err := unix.Setns(int(mntns.Fd()), unix.CLONE_NEWNS); err != nil {
			return nil, err
		}
		fd, err := unix.OpenTree(unix.AT_FDCWD, "/", unix.OPEN_TREE_CLONE|unix.OPEN_TREE_CLOEXEC)
		if err != nil {
			return nil, err
		}
		return os.NewFile(uintptr(fd), "rootfs"), nil
	})
}

// tree is a mount prepared before leaving the filesystem of the machine.
type tree struct {
	target string
	fd     int
	dir    bool
}

func cloneTree(source, target string, attr uint64) (tree, error) {
	i, err := os.Stat(source)
	if err != nil {
		return tree{}, err
	}
	fd, err := unix.OpenTree(unix.AT_FDCWD, source, unix.OPEN_TREE_CLONE|unix.OPEN_TREE_CLOEXEC|unix.AT_RECURSIVE)
	if err != nil {
		return tree{}, fmt.Errorf("mount %s: %w", source, err)
	}
	if err := unix.MountSetattr(fd, "", unix.AT_EMPTY_PATH|unix.AT_RECURSIVE, &unix.MountAttr{Attr_set: attr}); err != nil {
		return tree{}, fmt.Errorf("mount attributes of %s: %w", source, err)
	}
	return tree{target, fd, i.IsDir()}, nil
}

// create creates the mount point.
func (t tree) create() error {
	err := os.MkdirAll(filepath.Dir(t.target), 0755)
	if t.dir && err == nil {
		err = os.MkdirAll(t.target, 0755)
	} else if err == nil && !fileExists(t.target) {
		err = os.WriteFile(t.target, nil, 0644)
	}
	return err
}

// attach is called inside the rootfs: its links can't reach the machine.
func (t tree) attach() error {
	if err := t.create(); err != nil {
		return err
	}
	const flags = unix.MOVE_MOUNT_F_EMPTY_PATH | unix.MOVE_MOUNT_T_SYMLINKS
	if err := unix.MoveMount(t.fd, "", unix.AT_FDCWD, t.target, flags); err != nil {
		return fmt.Errorf("mount on %s: %w", t.target, err)
	}
	return unix.Close(t.fd)
}

// newProc prepares a mount of /proc. In a container it's permitted only while
// the previous one is visible.
func newProc() (tree, error) {
	fs, err := unix.Fsopen("proc", unix.FSOPEN_CLOEXEC)
	if err != nil {
		return tree{}, err
	}
	defer unix.Close(fs)
	if err := unix.FsconfigCreate(fs); err != nil {
		return tree{}, fmt.Errorf("/proc: %w", err)
	}
	fd, err := unix.Fsmount(fs, unix.FSMOUNT_CLOEXEC, unix.MOUNT_ATTR_NOSUID|unix.MOUNT_ATTR_NODEV|unix.MOUNT_ATTR_NOEXEC)
	if err != nil {
		return tree{}, fmt.Errorf("mount /proc: %w", err)
	}
	return tree{"/proc", fd, true}, nil
}

// rootfsMounts is like mounts for a workspace with a rootfs.
func (c *Command) rootfsMounts() error {
	resolv := c.resolvConf()
	var trees []tree
	var err error
	add := func(source, target string, attr uint64) {
		if err == nil {
			var t tree
			if t, err = cloneTree(source, target, attr); err == nil {
				trees = append(trees, t)
			}
		}
	}
	add(c.Tmp, "/tmp", attrBase)
	add(c.Workspace, WorkspaceDir, attrBase)
	add(c.Secrets, SecretsDir, attrReadOnly|unix.MOUNT_ATTR_NOEXEC)
	for _, p := range c.Spec.ReadOnly {
		add(p, p, attrReadOnly)
	}
	for _, p := range c.Spec.Writable {
		add(p, p, attrBase)
	}
	if c.Qemu != "" {
		add(c.Qemu, qemuPath, attrReadOnly)
	}
	nodes := len(trees)
	for source, target := range c.deviceNodes() {
		add(source, target, unix.MOUNT_ATTR_NOSUID|unix.MOUNT_ATTR_NOEXEC)
	}
	if err != nil {
		return err
	}
	proc, err := newProc()
	if err != nil {
		return err
	}

	if err := unix.MoveMount(c.RootFD, "", unix.AT_FDCWD, c.Root, unix.MOVE_MOUNT_F_EMPTY_PATH); err != nil {
		return fmt.Errorf("mount of the rootfs: %w", err)
	}
	unix.Close(c.RootFD)
	if err := os.Chdir(c.Root); err != nil {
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

	// Only the files of the workspace are reachable from here, so what its
	// commands have written can't damage the machine. The new files are
	// assigned to its root.
	umask := unix.Umask(0022)
	defer unix.Umask(umask)
	for _, i := range []func(int) error{unix.Setfsgid, unix.Setfsuid} {
		if err := i(int(c.Spec.Base)); err != nil {
			return err
		}
	}
	err = c.rootfsFiles(resolv)
	for _, t := range trees[:nodes] {
		if err == nil && !strings.HasPrefix(t.target, "/run/") {
			err = t.create()
		}
	}
	for _, i := range []func(int) error{unix.Setfsuid, unix.Setfsgid} {
		if ferr := i(0); err == nil {
			err = ferr
		}
	}
	if err != nil {
		return err
	}
	if !c.Spec.Root {
		if err := os.Lchown(HomeDir, int(c.Spec.UID), int(c.Spec.UID)); err != nil {
			return err
		}
	}
	if err := unix.Mount("tmpfs", "/run", "tmpfs", unix.MS_NOSUID|unix.MS_NODEV,
		fmt.Sprintf("mode=0755,size=64m,uid=%d,gid=%d", c.Spec.Base, c.Spec.Base)); err != nil {
		return fmt.Errorf("mount /run: %w", err)
	}
	for _, t := range trees[:nodes] {
		if err := t.attach(); err != nil {
			return err
		}
	}
	if err := c.mountDev("/dev", func() error {
		for _, t := range trees[nodes:] {
			if err := t.attach(); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		return err
	}
	if err := proc.attach(); err != nil {
		return err
	}
	return bind("/proc/sys", "/proc/sys", attrReadOnly)
}

// rootfsFiles updates the rootfs before the mounts.
func (c *Command) rootfsFiles(resolv []byte) error {
	for _, d := range []string{"/proc", "/dev", "/run", "/tmp", "/etc", WorkspaceDir} {
		if err := os.MkdirAll(d, 0755); err != nil {
			return err
		}
	}
	if len(resolv) > 0 {
		const f = "/etc/resolv.conf"
		if old, err := readRegular(f); err != nil || string(old) != string(resolv) {
			// Also a link to a file of /run.
			if err := os.Remove(f); err != nil && !os.IsNotExist(err) {
				return err
			}
			if err := os.WriteFile(f, resolv, 0644); err != nil {
				return err
			}
		}
	}
	if c.Spec.Root {
		return nil
	}
	for file, line := range map[string]string{
		"/etc/passwd": fmt.Sprintf("%s:x:%d:%[2]d::%s:/bin/sh\n", UserName, rootfsUser, HomeDir),
		"/etc/group":  fmt.Sprintf("%s:x:%d:\n", UserName, rootfsUser),
	} {
		old, _ := readRegular(file)
		if strings.Contains("\n"+string(old), "\n"+UserName+":") {
			continue
		}
		if len(old) > 0 && old[len(old)-1] != '\n' {
			old = append(old, '\n')
		}
		if err := os.WriteFile(file, append(old, line...), 0644); err != nil {
			return err
		}
	}
	return os.MkdirAll(HomeDir, 0755)
}

// readRegular never blocks, i.e. on a FIFO.
func readRegular(name string) ([]byte, error) {
	i, err := os.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !i.Mode().IsRegular() || i.Size() > 1<<20 {
		return nil, errors.New("not a regular file")
	}
	return os.ReadFile(name)
}

// rootCapabilities are those of the root of the workspace, valid only on the
// ids of its user namespace: they are needed to install packages.
var rootCapabilities = map[uintptr]bool{
	unix.CAP_CHOWN: true, unix.CAP_DAC_OVERRIDE: true, unix.CAP_FOWNER: true, unix.CAP_FSETID: true, unix.CAP_KILL: true,
	unix.CAP_SETGID: true, unix.CAP_SETUID: true, unix.CAP_SETFCAP: true, unix.CAP_SYS_CHROOT: true,
}

// launch is what the last step executes, inside the user namespace.
type launch struct {
	Path      string
	Args, Env []string
	Dir       string
	Root      bool
	Binfmt    string
	I386      bool
}

// launcher is the process that becomes the command.
type launcher struct {
	pid int
	in  *os.File
	out *os.File
	dec *json.Decoder
}

// newLauncher starts the last step. It must be called before mounts: the loader
// and the libraries of the daemon are those of the machine and never those of
// the rootfs, that the commands can replace. pivot_root changes also its root.
func (c *Command) newLauncher() (*launcher, error) {
	if err := unix.Mount("", "/", "", unix.MS_PRIVATE|unix.MS_REC, ""); err != nil {
		return nil, fmt.Errorf("mount namespace: %w", err)
	}
	// The mapping of the users is written with the pid of this namespace.
	if err := unix.Mount("proc", "/proc", "proc", unix.MS_NOSUID|unix.MS_NODEV|unix.MS_NOEXEC, ""); err != nil {
		return nil, fmt.Errorf("mount /proc: %w", err)
	}
	var in, out [2]int
	for _, p := range []*[2]int{&in, &out} {
		if err := unix.Pipe2(p[:], unix.O_CLOEXEC); err != nil {
			return nil, err
		}
	}
	pid, err := syscall.ForkExec("/proc/self/exe", []string{execName}, &syscall.ProcAttr{Dir: "/",
		Env: []string{"GOMAXPROCS=1"}, Files: []uintptr{0, 1, 2, uintptr(in[0]), uintptr(out[1])},
		Sys: &syscall.SysProcAttr{Cloneflags: unix.CLONE_NEWUSER, UidMappings: idMap(c.Spec.Base),
			GidMappings: idMap(c.Spec.Base), GidMappingsEnableSetgroups: true, Credential: &syscall.Credential{}}})
	unix.Close(in[0])
	unix.Close(out[1])
	if err != nil {
		return nil, fmt.Errorf("user namespace: %w", err)
	}
	l := &launcher{pid: pid, in: os.NewFile(uintptr(in[1]), "launch"), out: os.NewFile(uintptr(out[0]), "result")}
	l.dec = json.NewDecoder(l.out)
	// It has loaded its libraries: the root can be changed.
	var ready message
	if err := l.dec.Decode(&ready); err != nil {
		return nil, fmt.Errorf("the last step isn't started: %w", err)
	}
	return l, nil
}

// run executes the command, after the mounts.
func (l *launcher) run(c *Command, command string) (int, error) {
	x := &launch{Path: command, Args: c.Args, Env: c.Env, Dir: c.dir(), Root: c.Spec.Root, I386: c.Spec.Arch == "386" && c.Qemu == ""}
	if c.Qemu != "" {
		x.Binfmt = archByName(c.Spec.Arch).binfmt(qemuPath)
	}
	defer l.out.Close()
	err := json.NewEncoder(l.in).Encode(x)
	l.in.Close()
	// The descriptor is closed by the exec of the command.
	var m message
	if derr := l.dec.Decode(&m); derr == nil {
		return 0, errors.New(m.Error)
	} else if err != nil {
		return 0, err
	}
	return l.pid, nil
}

// execute is the last step: it's replaced by the command.
func execute(result *json.Encoder) error {
	if err := result.Encode(message{}); err != nil {
		return err
	}
	in := os.NewFile(commandFD, "launch")
	l := &launch{}
	err := json.NewDecoder(in).Decode(l)
	in.Close()
	if err != nil {
		return err
	}
	if err := unix.Unshare(unix.CLONE_NEWNS); err != nil {
		return fmt.Errorf("mount namespace: %w", err)
	}
	if l.Binfmt != "" {
		// It's of this user namespace only.
		const dir = "/proc/sys/fs/binfmt_misc"
		if err := unix.Mount("binfmt_misc", dir, "binfmt_misc", unix.MS_NOSUID|unix.MS_NODEV|unix.MS_NOEXEC, ""); err != nil {
			return fmt.Errorf("binfmt_misc (it needs the kernel 6.7 or newer): %w", err)
		}
		if err := os.WriteFile(dir+"/register", []byte(l.Binfmt), 0200); err != nil {
			return fmt.Errorf("registration of QEMU: %w", err)
		}
	}
	keep := rootCapabilities
	if !l.Root {
		keep = nil
	}
	if err := restrict(keep, l.I386); err != nil {
		return err
	}
	if !l.Root {
		if err := syscall.Setgroups([]int{rootfsUser}); err != nil {
			return err
		}
		if err := syscall.Setresgid(rootfsUser, rootfsUser, rootfsUser); err != nil {
			return err
		}
		if err := syscall.Setresuid(rootfsUser, rootfsUser, rootfsUser); err != nil {
			return err
		}
	}
	if err := unix.Chdir(l.Dir); err != nil {
		return err
	}
	return fmt.Errorf("error on start the command: %w", unix.Exec(l.Path, l.Args, l.Env))
}

func init() {
	if len(os.Args) != 1 {
		return
	}
	switch os.Args[0] {
	case usernsName:
		_, _ = os.Stdin.Read(make([]byte, 1))
		os.Exit(0)
	case execName:
		runtime.LockOSThread()
		unix.CloseOnExec(statusFD)
		result := json.NewEncoder(os.NewFile(statusFD, "result"))
		err := execute(result)
		_ = result.Encode(message{Error: err.Error()})
		os.Exit(125)
	}
}
