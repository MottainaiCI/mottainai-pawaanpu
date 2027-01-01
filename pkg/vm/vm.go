/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

// Package vm creates virtual machines from an image with the Pawaanpu daemon.
// The image is never modified: every machine has its own disk and its own CA,
// supplied through the fw_cfg device of QEMU (command provision of the daemon),
// so nobody else can use it. The machines are processes of the caller and don't
// survive it. The files of the persistent ones remain: see Start.
package vm

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	mrand "math/rand/v2"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	pawaanpu "github.com/MottainaiCI/mottainai-pawaanpu/pkg/client"
	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/pki"
	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/transport/tcp"
	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/transport/vsock"
)

const (
	// ServerName is the default name on the certificate of the machines.
	ServerName = "pawaanpu-vm"

	fwCfg    = "opt/org.mottainai.pawaanpu/"
	validity = 30 * 24 * time.Hour
	// The certificates of a persistent machine are renewed at every start.
	persistentValidity = 365 * 24 * time.Hour

	bootTimeout = 2 * time.Minute
	attempts    = 5
)

// QEMU contains the options of a machine executed with QEMU.
type QEMU struct {
	// Image is the disk with the system. It's used read-only. If it must be
	// downloaded or prepared, use Images.Resolve before Create.
	Image  Image  `yaml:"image,omitempty"`
	Format string `yaml:"format,omitempty"` // qcow2 (default) or raw.
	// Setup prepares the image one time.
	Setup *Setup `yaml:"setup,omitempty"`
	// Disk is the size of the disk of the task, i.e. 40G. Default: that of
	// the image.
	Disk string `yaml:"disk,omitempty"`
	// Arch is the architecture of the image, default that of the host. The
	// others are emulated.
	Arch   string `yaml:"arch,omitempty"`
	CPUs   int    `yaml:"cpus,omitempty"`   // Default 2.
	Memory int    `yaml:"memory,omitempty"` // MiB, default 2048.
	// ConsoleSize is the max size in MiB, default 4, of the output of the serial
	// console on the disk of the host: the oldest is removed.
	ConsoleSize int `yaml:"console_size,omitempty"`
	// Accel is auto (default: KVM if available), kvm or tcg (emulation).
	Accel string `yaml:"accel,omitempty"`
	// Transport is vsock (default) or tcp, on the loopback of the host.
	Transport string `yaml:"transport,omitempty"`
	// Network is none (default) or user: the machine can open connections
	// also to the services of the host and of its networks.
	Network     string        `yaml:"network,omitempty"`
	BootTimeout time.Duration `yaml:"boot_timeout,omitempty"` // Default 2m.
	Qemu        string        `yaml:"qemu,omitempty"`         // Default qemu-system-<arch>.
	Machine     string        `yaml:"machine,omitempty"`
	Firmware    string        `yaml:"firmware,omitempty"` // Mandatory for arm64.
	// Args are other options of QEMU, after those generated. {name} and {dir}
	// are the name of the machine and the directory of its files.
	Args []string `yaml:"args,omitempty"`
}

// Definition is a machine executed with QEMU or with an external command.
type Definition struct {
	QEMU `yaml:",inline"`

	// Command is used in place of QEMU, i.e. for libvirt: it's executed with
	// the argument create, and it must print the endpoint of the runtime,
	// and at the end with the argument destroy.
	Command []string `yaml:"command,omitempty"`
}

var archs = map[string]struct{ qemu, machine, vsock, net string }{
	"amd64":   {"qemu-system-x86_64", "q35", "vhost-vsock-pci", "virtio-net-pci"},
	"arm64":   {"qemu-system-aarch64", "virt", "vhost-vsock-pci", "virtio-net-pci"},
	"riscv64": {"qemu-system-riscv64", "virt", "vhost-vsock-pci", "virtio-net-pci"},
}

// Validate verifies the options and defines the default values.
func (d *Definition) Validate() error {
	if len(d.Command) == 0 {
		return d.QEMU.Validate()
	}
	if !d.Image.IsZero() || d.Setup != nil || d.Qemu != "" || len(d.Args) > 0 {
		return errors.New("the option command replaces the options of QEMU")
	}
	return d.QEMU.timeout()
}

func (v *QEMU) timeout() error {
	if v.BootTimeout == 0 {
		v.BootTimeout = bootTimeout
	}
	if v.BootTimeout < 0 {
		return errors.New("invalid boot_timeout")
	}
	return nil
}

// Validate verifies the options and defines the default values.
func (v *QEMU) Validate() error {
	def := func(p *string, d string) {
		if *p == "" {
			*p = d
		}
	}
	if err := v.timeout(); err != nil {
		return err
	}
	def(&v.Format, "qcow2")
	def(&v.Arch, runtime.GOARCH)
	def(&v.Accel, "auto")
	def(&v.Transport, "vsock")
	def(&v.Network, "none")
	if v.CPUs == 0 {
		v.CPUs = 2
	}
	if v.Memory == 0 {
		v.Memory = 2048
	}
	if v.ConsoleSize == 0 {
		v.ConsoleSize = defaultConsole
	}
	a, ok := archs[v.Arch]
	if !ok {
		return fmt.Errorf("unsupported arch %q", v.Arch)
	}
	def(&v.Qemu, a.qemu)
	def(&v.Machine, a.machine)
	for _, x := range []struct {
		name, value string
		values      string
	}{{"format", v.Format, "qcow2 raw"}, {"accel", v.Accel, "auto kvm tcg"}, {"transport", v.Transport, "vsock tcp"},
		{"network", v.Network, "none user"}} {
		if !strings.Contains(" "+x.values+" ", " "+x.value+" ") {
			return fmt.Errorf("invalid %s %q: use one of %s", x.name, x.value, x.values)
		}
	}
	switch {
	case v.CPUs < 0 || v.Memory < 0:
		return errors.New("invalid cpus or memory")
	case v.ConsoleSize < 0 || v.ConsoleSize > maxConsole:
		return fmt.Errorf("invalid console_size: it must be between 1 and %d MiB", maxConsole)
	case v.Arch == "arm64" && v.Firmware == "":
		return errors.New("the option firmware is mandatory for arm64")
	case v.Accel == "kvm" && v.Arch != runtime.GOARCH:
		return fmt.Errorf("kvm can't execute %s on %s", v.Arch, runtime.GOARCH)
	}
	if err := v.Image.validate(); err != nil {
		return err
	}
	if v.Setup != nil {
		return v.Setup.validate()
	}
	return nil
}

// Options of a new machine.
type Options struct {
	Definition *Definition // Already validated.
	// Dir contains the directories of the machines.
	Dir string
	// ID is the name of the directory of the machine, default a random one.
	ID string
	// Persistent machines have a complete copy of the image, they can restart
	// and Shutdown keeps their files. They need an ID and QEMU.
	Persistent bool
	ServerName string // Name on the certificate, default ServerName.
	// Expires is the end of the certificate of the machine, that RenewServer
	// moves up to CAExpires. Without them both last 30 days, a year if it's
	// persistent.
	Expires, CAExpires time.Time
	// Created is called by Create with the directory of the machine, before
	// its start: i.e. to store there what is needed if the caller is killed.
	Created func(dir string) error
	// Ports of the daemon inside the machine, 0 for the defaults.
	Ports pawaanpu.PlanePorts
	// Ready is called until it doesn't return an error. The default verifies
	// that the daemon answers with the certificate of the machine.
	Ready func(context.Context, *Machine) error
	// Report receives the warnings.
	Report func(string)
}

// Machine is a running machine.
type Machine struct {
	Name     string
	Endpoint pawaanpu.Endpoint

	o    Options
	def  *Definition
	dir  string
	lock *os.File
	ca   *pki.CA // The key is never saved.

	mu     sync.Mutex
	server *x509.Certificate

	cmd     *exec.Cmd
	exited  <-chan struct{} // Closed at the end of QEMU.
	exitErr func() error    // After exited.
	monitor *monitor        // Only if persistent.
	console *console        // Of QEMU.
	created bool            // With the external command.
}

// tailBuffer keeps the last output of a process or of a console.
type tailBuffer struct {
	mu   sync.Mutex
	data []byte
}

func (b *tailBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.data = append(b.data, p...); len(b.data) > 4096 {
		b.data = b.data[len(b.data)-4096:]
	}
	return len(p), nil
}

func (b *tailBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return strings.TrimSpace(string(b.data))
}

// Clean removes the directories left by a process killed: those of the active
// machines are locked.
func Clean(base string) {
	dirs, _ := filepath.Glob(filepath.Join(base, "*"))
	for _, d := range dirs {
		CleanDir(d)
	}
}

// CleanDir removes the directory of a machine if it isn't active, with its
// processes that survived. If they can't be terminated the files remain.
func CleanDir(dir string) bool {
	f, err := os.Open(filepath.Join(dir, "lock"))
	if err != nil {
		return false // Just created, or not a machine.
	}
	defer f.Close()
	return syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) == nil && terminate(dir) && os.RemoveAll(dir) == nil
}

func (o *Options) defaults() error {
	if o.Persistent && (o.ID == "" || len(o.Definition.Command) > 0) {
		return errors.New("a persistent machine needs an id and QEMU")
	}
	if d := o.Definition; len(d.Command) == 0 && (d.Image.remote() || d.Setup != nil) {
		return errors.New("the image must be downloaded or prepared before the creation of the machine")
	}
	if o.ServerName == "" {
		o.ServerName = ServerName
	}
	if o.Ready == nil {
		o.Ready = handshake
	}
	if o.Report == nil {
		o.Report = func(string) {}
	}
	return nil
}

// Create starts a machine and waits for its daemon. The caller must call
// Destroy.
func Create(ctx context.Context, o Options) (*Machine, error) {
	if err := o.defaults(); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(o.Dir, 0700); err != nil {
		return nil, err
	}
	dir, err := filepath.Join(o.Dir, o.ID), error(nil)
	if o.ID == "" {
		dir, err = os.MkdirTemp(o.Dir, "vm-")
	} else {
		err = os.Mkdir(dir, 0700)
	}
	if err != nil {
		return nil, err
	}
	m := newMachine(o, dir)
	if err := m.start(ctx, true); err != nil {
		m.Destroy()
		return nil, err
	}
	return m, nil
}

// Start starts again a persistent machine from its files, with new
// certificates. If it fails the files remain.
func Start(ctx context.Context, o Options) (*Machine, error) {
	if err := o.defaults(); err != nil {
		return nil, err
	}
	if !o.Persistent {
		return nil, errors.New("only a persistent machine can be started again")
	}
	m := newMachine(o, filepath.Join(o.Dir, o.ID))
	if err := m.start(ctx, false); err != nil {
		m.kill()
		m.unlock()
		return nil, err
	}
	return m, nil
}

func newMachine(o Options, dir string) *Machine {
	return &Machine{o: o, def: o.Definition, dir: dir, Name: name(dir)}
}

// escape doubles the commas of a path in the options of QEMU.
func escape(path string) string { return strings.ReplaceAll(path, ",", ",,") }

func (vm *Machine) path(name string) string { return filepath.Join(vm.dir, name) }

func (vm *Machine) start(ctx context.Context, create bool) error {
	var err error
	if vm.lock, err = os.OpenFile(vm.path("lock"), os.O_CREATE|os.O_RDWR, 0600); err != nil {
		return err
	}
	if err := syscall.Flock(int(vm.lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return err
	}
	if create && vm.o.Created != nil {
		if err := vm.o.Created(vm.dir); err != nil {
			return err
		}
	}
	if !create && !terminate(vm.dir) {
		return errors.New("the machine is still used by the process of a previous start")
	}
	if err := vm.certificates(); err != nil {
		return fmt.Errorf("certificates of the virtual machine: %w", err)
	}
	if vm.o.Persistent && create {
		// The time of the copy depends on the size of the image.
		if err := vm.copyImage(ctx); err != nil {
			return err
		}
	}
	ctx, cancel := context.WithTimeout(ctx, vm.def.BootTimeout)
	defer cancel()
	if len(vm.def.Command) > 0 {
		if err := vm.create(ctx); err != nil {
			return err
		}
		return vm.wait(ctx)
	}

	if !vm.o.Persistent {
		args := []string{"create", "-q", "-f", "qcow2", "-b", vm.def.Image.Path, "-F", vm.def.Format, vm.path("disk.qcow2")}
		if vm.def.Disk != "" {
			args = append(args, vm.def.Disk)
		}
		if err := qemuImg(ctx, args...); err != nil {
			return err
		}
	}
	for i := 1; ; i++ {
		// The CID and the ports could be used by others: QEMU exits.
		err := vm.boot(ctx)
		if err == nil || ctx.Err() != nil || i == attempts || !vm.addressInUse() {
			return err
		}
		vm.kill()
		time.Sleep(200 * time.Millisecond)
	}
}

func qemuImg(ctx context.Context, args ...string) error {
	if out, err := exec.CommandContext(ctx, "qemu-img", args...).CombinedOutput(); err != nil {
		return fmt.Errorf("error on create the disk of the virtual machine: %w: %s", err, bytes.TrimSpace(out))
	}
	return nil
}

// copyImage creates a disk that doesn't depend on the image: it could be
// replaced during the life of the machine.
func (vm *Machine) copyImage(ctx context.Context) error {
	disk := vm.path("disk.qcow2")
	if err := qemuImg(ctx, "convert", "-f", vm.def.Format, "-O", "qcow2", vm.def.Image.Path, disk); err != nil {
		return err
	}
	if vm.def.Disk == "" {
		return nil
	}
	return qemuImg(ctx, "resize", "-q", "-f", "qcow2", disk, vm.def.Disk)
}

func (vm *Machine) validity() time.Duration {
	if vm.o.Persistent {
		return persistentValidity
	}
	return validity
}

// certificates creates the CA used only by this machine.
func (vm *Machine) certificates() error {
	for _, f := range []string{"ca.crt", "server.crt", "server.key"} { // Of the previous start.
		if err := os.Remove(vm.path(f)); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	var err error
	end := vm.o.CAExpires
	if end.IsZero() {
		end = time.Now().Add(vm.validity())
	}
	if vm.ca, err = pki.NewCA("Virtual machine "+vm.Name, time.Until(end)); err != nil {
		return err
	}
	if err := os.WriteFile(vm.path("ca.crt"), vm.CA(), 0600); err != nil {
		return err
	}
	if e := vm.o.Expires; !e.IsZero() && e.Before(end) {
		end = e
	}
	cert, key, err := vm.ca.Issue(vm.o.ServerName, []string{vm.o.ServerName}, true, time.Until(end))
	if err != nil {
		return err
	}
	b, _ := pem.Decode(cert)
	if vm.server, err = x509.ParseCertificate(b.Bytes); err != nil {
		return err
	}
	return pki.WriteFiles(vm.path("server.crt"), vm.path("server.key"), cert, key)
}

// CA returns the certificate, as PEM, that verifies the machine.
func (vm *Machine) CA() []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: vm.ca.Cert.Raw})
}

// Expires returns the end of the validity of the CA: after it the certificates
// can't be renewed.
func (vm *Machine) Expires() time.Time { return vm.ca.Cert.NotAfter }

// RenewServer extends the certificate of the machine, without a restart. send
// delivers it, as DER, to the daemon: see RuntimeClient.UpdateCertificate. It isn't
// called if the certificate is already valid until the end requested.
func (vm *Machine) RenewServer(end time.Time, send func(der []byte) error) error {
	vm.mu.Lock()
	defer vm.mu.Unlock()
	if end.After(vm.ca.Cert.NotAfter) {
		return fmt.Errorf("the CA of the machine expires on %s", vm.ca.Cert.NotAfter.UTC().Format(time.RFC3339))
	}
	if !end.Truncate(time.Second).After(vm.server.NotAfter) {
		return nil
	}
	der, err := vm.ca.Sign(vm.server.PublicKey, vm.o.ServerName, vm.server.DNSNames, true, time.Until(end))
	if err != nil {
		return err
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		return err
	}
	if err := send(der); err != nil {
		return err
	}
	vm.server = c
	return nil
}

// Permit returns the certificate, as PEM, that admits the owner of a key to
// the machine for a duration, 0 for the whole life of a temporary machine or 30
// days for a persistent one. The private key isn't needed.
func (vm *Machine) Permit(name string, key crypto.PublicKey, d time.Duration) ([]byte, error) {
	if d <= 0 {
		d = vm.clientValidity()
	}
	der, err := vm.ca.Sign(key, name, nil, false, d)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), err
}

// Revoke returns the list, as DER, of the certificates of Permit not valid
// anymore, and of the users removed: see RuntimeClient.UpdateRevocationList.
func (vm *Machine) Revoke(number int64, serials []*big.Int, users ...string) ([]byte, error) {
	return vm.ca.Revoke(number, serials, users...)
}

func (vm *Machine) clientValidity() time.Duration {
	if vm.o.CAExpires.IsZero() {
		return validity
	}
	return time.Until(vm.ca.Cert.NotAfter)
}

// ClientTLS creates the credentials of a client of the machine.
func (vm *Machine) ClientTLS(name string) (*tls.Config, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := vm.ca.Sign(&key.PublicKey, name, nil, false, vm.clientValidity())
	if err != nil {
		return nil, err
	}
	c := vm.verify()
	c.Certificates = []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}
	return c, nil
}

// verify returns the configuration of a client without a certificate.
func (vm *Machine) verify() *tls.Config {
	roots := x509.NewCertPool()
	roots.AddCert(vm.ca.Cert)
	return &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots, ServerName: vm.o.ServerName}
}

// handshake verifies the certificate of the machine on all the planes: with
// TLS 1.3 the client completes it before the check of its own certificate.
func handshake(ctx context.Context, vm *Machine) error {
	e := vm.Endpoint
	for i, port := range []uint32{e.Ports.Control, e.Ports.Data, e.Ports.Events} {
		var c net.Conn
		var err error
		if e.Transport == "vsock" {
			if port == 0 {
				port = 5000 + uint32(i)
			}
			c, err = vsock.Dial(ctx, e.CID, port)
		} else {
			if port == 0 {
				port = 8443 + uint32(i)
			}
			c, err = tcp.Dial(ctx, net.JoinHostPort(e.Host, strconv.FormatUint(uint64(port), 10)))
		}
		if err != nil {
			return err
		}
		err = tls.Client(c, vm.verify()).HandshakeContext(ctx)
		c.Close()
		if err != nil {
			return err
		}
	}
	return nil
}

// create executes the external command.
func (vm *Machine) create(ctx context.Context) error {
	vm.created = true // Also a partial creation must be removed.
	out, err := vm.external(ctx, "create")
	if err != nil {
		return err
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	e, _, err := pawaanpu.ParseEndpoint(strings.TrimSpace(lines[len(lines)-1]), "")
	if err == nil && (e.Transport == "vsock" && e.CID == 0 || e.Transport == "tcp" && e.Host == "") {
		err = errors.New("address missing")
	}
	if err != nil {
		return fmt.Errorf("the command of the virtual machine must print the endpoint: %w", err)
	}
	e.Ports = vm.o.Ports
	vm.Endpoint = e
	return nil
}

func (vm *Machine) external(ctx context.Context, action string) (string, error) {
	cmd := exec.CommandContext(ctx, vm.def.Command[0], append(append([]string{}, vm.def.Command[1:]...), action)...)
	cmd.Env = append(os.Environ(), "PAWAANPU_VM_NAME="+vm.Name, "PAWAANPU_VM_DIR="+vm.dir)
	cmd.WaitDelay = 5 * time.Second // The machine could have the same output.
	var stdout bytes.Buffer
	stderr := &tailBuffer{}
	cmd.Stdout, cmd.Stderr = &stdout, stderr
	if err := cmd.Run(); err != nil && !errors.Is(err, exec.ErrWaitDelay) {
		return "", fmt.Errorf("error on %s the virtual machine: %w: %s", action, err, stderr)
	}
	return stdout.String(), nil
}

// kvm returns true if the virtualization of the processor is available.
func (v *QEMU) kvm() (bool, error) {
	if v.Accel == "tcg" || v.Arch != runtime.GOARCH {
		return false, nil
	}
	f, err := os.OpenFile("/dev/kvm", os.O_RDWR, 0)
	if err == nil {
		f.Close()
		return true, nil
	}
	if v.Accel == "kvm" {
		return false, fmt.Errorf("kvm not available: %w", err)
	}
	return false, nil
}

// arguments returns those of QEMU with the endpoint of the runtime.
func (vm *Machine) arguments() ([]string, error) {
	v, ports := vm.def, vm.o.Ports
	kvm, err := v.kvm()
	if err != nil {
		return nil, err
	}
	accel, cpu := "tcg", "max"
	if kvm {
		accel, cpu = "kvm", "host"
	}
	path := func(n string) string { return escape(vm.path(n)) }
	args := []string{"-name", vm.Name, "-nodefaults", "-no-user-config", "-display", "none",
		"-sandbox", "on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny",
		"-machine", v.Machine + ",accel=" + accel, "-cpu", cpu, "-smp", strconv.Itoa(v.CPUs), "-m", strconv.Itoa(v.Memory) + "M",
		"-drive", "if=none,id=disk0,format=qcow2,discard=unmap,file=" + path("disk.qcow2"), "-device", "virtio-blk-pci,drive=disk0",
		"-device", "virtio-rng-pci", "-chardev", "socket,id=console0,fd=" + consoleFD, "-serial", "chardev:console0"}
	if vm.o.Persistent {
		args = append(args, "-chardev", "socket,id=monitor0,fd="+monitorFD, "-mon", "chardev=monitor0,mode=control")
	} else {
		args = append(args, "-no-reboot")
	}
	if v.Firmware != "" {
		args = append(args, "-bios", v.Firmware)
	}
	for _, f := range []string{"server.crt", "server.key", "ca.crt"} {
		args = append(args, "-fw_cfg", "name="+fwCfg+f+",file="+path(f))
	}
	netdev := ""
	if v.Network == "user" {
		netdev = "user,id=net0"
	}
	if v.Transport == "vsock" {
		if f, err := os.OpenFile("/dev/vhost-vsock", os.O_RDWR, 0); err != nil {
			return nil, fmt.Errorf("vsock not available (kernel module vhost_vsock) for the virtual machine: %w", err)
		} else {
			f.Close()
		}
		// The first ones are often used by the static machines.
		cid := uint32(1<<16 + mrand.IntN(1<<31-1<<16))
		vm.Endpoint = pawaanpu.Endpoint{Transport: "vsock", CID: cid, Ports: ports}
		args = append(args, "-device", archs[v.Arch].vsock+",guest-cid="+strconv.FormatUint(uint64(cid), 10))
	} else {
		if netdev == "" {
			netdev = "user,id=net0,restrict=on"
		}
		vm.Endpoint = pawaanpu.Endpoint{Transport: "tcp", Host: "127.0.0.1"}
		for _, p := range []struct {
			host       *uint32
			guest, def uint32
		}{{&vm.Endpoint.Ports.Control, ports.Control, 8443}, {&vm.Endpoint.Ports.Data, ports.Data, 8444},
			{&vm.Endpoint.Ports.Events, ports.Events, 8445}} {
			l, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				return nil, err
			}
			defer l.Close() // At the end: the ports must be different.
			*p.host = uint32(l.Addr().(*net.TCPAddr).Port)
			if p.guest == 0 {
				p.guest = p.def
			}
			netdev += fmt.Sprintf(",hostfwd=tcp:127.0.0.1:%d-:%d", *p.host, p.guest)
		}
	}
	if netdev != "" {
		args = append(args, "-netdev", netdev, "-device", archs[v.Arch].net+",netdev=net0")
	}
	r := strings.NewReplacer("{name}", vm.Name, "{dir}", vm.dir)
	for _, a := range v.Args {
		args = append(args, r.Replace(a))
	}
	return args, nil
}

func (vm *Machine) boot(ctx context.Context) error {
	args, err := vm.arguments()
	if err != nil {
		return err
	}
	if strings.Contains(strings.Join(args, " "), "accel=tcg") {
		vm.o.Report("Warn: the virtual machine is emulated, without KVM: it's much slower")
	}
	log, err := os.Create(vm.path("qemu.log"))
	if err != nil {
		return err
	}
	defer log.Close()
	c, output, err := newConsole(vm.path(consoleFile), vm.def.ConsoleSize)
	if err != nil {
		return err
	}
	defer output.Close()
	vm.console = c
	cmd := exec.Command(vm.def.Qemu, args...)
	cmd.Stdout, cmd.Stderr = log, log
	cmd.ExtraFiles = []*os.File{nil, output} // The first is that of the monitor.
	if vm.o.Persistent {
		m, qemu, err := newMonitor()
		if err != nil {
			output.Close()
			c.close()
			return err
		}
		defer qemu.Close()
		cmd.ExtraFiles[0], vm.monitor = qemu, m
	}
	exited, wait, err := spawn(cmd)
	if err != nil {
		vm.closeMonitor()
		vm.console.close()
		return fmt.Errorf("error on start the virtual machine: %w", err)
	}
	vm.exitErr = wait
	vm.cmd, vm.exited = cmd, exited
	return vm.wait(ctx)
}

// spawn starts a process that doesn't survive the caller. The channel is closed
// at its end: then the function returns its error.
func spawn(cmd *exec.Cmd) (<-chan struct{}, func() error, error) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGKILL}
	started, exited := make(chan error, 1), make(chan struct{})
	var result error
	go func() {
		// The signal is sent at the end of the thread that started it.
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		err := cmd.Start()
		started <- err
		if err == nil {
			result = cmd.Wait()
			close(exited)
		}
	}()
	return exited, func() error { return result }, <-started
}

// addressInUse returns true if QEMU ended for a CID or a port not available, or
// if the disk is still used by the process of a caller just killed.
func (vm *Machine) addressInUse() bool {
	log := readTail(vm.path("qemu.log"), 64<<10)
	return bytes.Contains(log, []byte("in use")) || bytes.Contains(log, []byte("Could not set up host forwarding")) ||
		bytes.Contains(log, []byte(`Failed to get "write" lock`))
}

// wait waits for the runtime of the machine.
func (vm *Machine) wait(ctx context.Context) error {
	for {
		attempt, cancel := context.WithTimeout(ctx, 5*time.Second)
		err := vm.o.Ready(attempt, vm)
		cancel()
		if err == nil {
			return nil
		}
		select {
		case <-vm.exited:
			log := readTail(vm.path("qemu.log"), maxTail)
			return fmt.Errorf("the virtual machine terminated during the boot: %v: %s", vm.exitErr(), tail(log))
		case <-ctx.Done():
			if errors.Is(ctx.Err(), context.Canceled) {
				return ctx.Err()
			}
			var log []byte
			if vm.console != nil {
				log = []byte(vm.console.String())
			} else { // The external command could write it.
				log = readTail(vm.path(consoleFile), maxTail)
			}
			return fmt.Errorf("the runtime of the virtual machine isn't available after %s: %w\nconsole: %s",
				vm.def.BootTimeout, err, tail(log))
		case <-time.After(300 * time.Millisecond):
		}
	}
}

func tail(b []byte) string {
	if len(b) > maxTail {
		b = b[len(b)-maxTail:]
	}
	return strings.ToValidUTF8(strings.TrimSpace(string(b)), "?")
}

// ByGuest returns true if a persistent machine ended because its system was
// shut down, and not for an error of QEMU. Use it after Exited.
func (vm *Machine) ByGuest() bool {
	if vm.monitor == nil {
		return false
	}
	select {
	case <-vm.monitor.done:
	case <-time.After(time.Second):
	}
	return vm.monitor.guest.Load()
}

func (vm *Machine) closeMonitor() {
	if vm.monitor != nil {
		vm.monitor.close()
	}
}

func (vm *Machine) unlock() {
	if vm.lock != nil {
		vm.lock.Close()
	}
}

// Shutdown asks to the system of a persistent machine to shut down, and at the
// end of the context it kills QEMU: then it returns false. The files remain. If
// the machine is already ended it only releases its files.
func (vm *Machine) Shutdown(ctx context.Context) bool {
	clean := true
	if vm.cmd != nil {
		// The request is lost if the system isn't ready to receive it.
		t := time.NewTicker(5 * time.Second)
		defer t.Stop()
		for wait := true; wait; {
			vm.monitor.execute("system_powerdown")
			select {
			case <-vm.exited:
				wait = false
			case <-ctx.Done():
				clean, wait = false, false
			case <-t.C:
			}
		}
	}
	vm.kill()
	vm.unlock()
	return clean
}

// Exited is closed if QEMU ends, i.e. because the system was stopped. With an
// external command it's nil.
func (vm *Machine) Exited() <-chan struct{} { return vm.exited }

func (vm *Machine) kill() {
	if vm.cmd == nil {
		return
	}
	// The disk is removed, or Shutdown was already tried.
	select {
	case <-vm.exited:
	default:
		_ = syscall.Kill(-vm.cmd.Process.Pid, syscall.SIGKILL)
	}
	<-vm.exited
	if !terminate(vm.dir) {
		vm.o.Report("Warn: the process of the virtual machine is still running")
	}
	vm.closeMonitor()
	vm.console.close()
	vm.cmd = nil
}

// Destroy removes the machine and its files.
func (vm *Machine) Destroy() {
	vm.kill()
	if vm.created {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		if _, err := vm.external(ctx, "destroy"); err != nil {
			vm.o.Report("Warn: " + err.Error())
		}
	}
	if err := os.RemoveAll(vm.dir); err != nil {
		vm.o.Report("Warn: error on remove the files of the virtual machine: " + err.Error())
	}
	vm.unlock()
}
