/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package isolation

import (
	"debug/elf"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

// The detection of the architecture and the registration of QEMU follow those
// of the native backend of anise box.

type arch struct {
	name    string // As GOARCH.
	qemu    string
	machine elf.Machine
	class   elf.Class
	data    elf.Data
}

var archs = []arch{
	{"amd64", "qemu-x86_64", elf.EM_X86_64, elf.ELFCLASS64, elf.ELFDATA2LSB},
	{"386", "qemu-i386", elf.EM_386, elf.ELFCLASS32, elf.ELFDATA2LSB},
	{"arm64", "qemu-aarch64", elf.EM_AARCH64, elf.ELFCLASS64, elf.ELFDATA2LSB},
	{"arm", "qemu-arm", elf.EM_ARM, elf.ELFCLASS32, elf.ELFDATA2LSB},
	{"riscv64", "qemu-riscv64", elf.EM_RISCV, elf.ELFCLASS64, elf.ELFDATA2LSB},
	{"ppc64le", "qemu-ppc64le", elf.EM_PPC64, elf.ELFCLASS64, elf.ELFDATA2LSB},
}

func archByName(name string) *arch {
	for i := range archs {
		if archs[i].name == name {
			return &archs[i]
		}
	}
	return nil
}

// native returns true if the kernel executes the programs without QEMU.
func (a *arch) native() bool {
	return a.name == runtime.GOARCH || a.name == "386" && runtime.GOARCH == "amd64"
}

func readArch(file string) *arch {
	f, err := elf.Open(file)
	if err != nil {
		return nil
	}
	defer f.Close()
	for i := range archs {
		if a := &archs[i]; a.machine == f.Machine && a.class == f.Class && a.data == f.Data {
			return a
		}
	}
	return nil
}

// resolve follows the links of a path as if root was the root of the
// filesystem. The rootfs is prepared by the administrator.
func resolve(root, name string) (string, error) {
	cur, todo := "/", strings.Split(name, "/")
	for links := 0; len(todo) > 0; {
		p := filepath.Join(cur, todo[0]) // Never over /.
		todo = todo[1:]
		t, err := os.Readlink(filepath.Join(root, p))
		if err != nil {
			cur = p
			continue
		}
		if links++; links > 40 {
			return "", errors.New("too many links")
		}
		if filepath.IsAbs(t) {
			cur = "/"
		}
		todo = append(strings.Split(t, "/"), todo...)
	}
	return filepath.Join(root, cur), nil
}

// rootfsArch returns the architecture of a rootfs. That of the configuration, if
// it's defined, must be the same.
func rootfsArch(rootfs, name string) (*arch, error) {
	if i, err := os.Stat(rootfs); err != nil {
		return nil, fmt.Errorf("rootfs not available: %w", err)
	} else if !i.IsDir() {
		return nil, fmt.Errorf("the rootfs %s isn't a directory", rootfs)
	}
	var found *arch
	for _, c := range []string{"/bin/sh", "/bin/bash", "/usr/bin/env", "/sbin/init"} {
		if f, err := resolve(rootfs, c); err == nil {
			if found = readArch(f); found != nil {
				break
			}
		}
	}
	switch {
	case name == "" && found == nil:
		return nil, errors.New("unknown architecture of the rootfs: define the option arch of the profile")
	case name == "":
		return found, nil
	case found != nil && found.name != name:
		return nil, fmt.Errorf("the architecture of the rootfs is %s instead of %s", found.name, name)
	}
	return archByName(name), nil
}

// findQemu returns the static binary of QEMU for the programs of another
// architecture.
func (a *arch) findQemu() (string, error) {
	for _, n := range []string{a.qemu, a.qemu + "-static"} {
		p, err := exec.LookPath(n)
		if err != nil {
			continue
		}
		if p, err = filepath.EvalSymlinks(p); err == nil && isStatic(p) {
			return p, nil
		}
	}
	return "", fmt.Errorf("the programs %s need a static %s on the machine", a.name, a.qemu)
}

func isStatic(file string) bool {
	f, err := elf.Open(file)
	if err != nil {
		return false
	}
	defer f.Close()
	for _, p := range f.Progs {
		if p.Type == elf.PT_INTERP {
			return false
		}
	}
	return true
}

// binfmt returns the rule to register QEMU. With the flag F the interpreter is
// opened now, so it doesn't need to exist in the rootfs.
func (a *arch) binfmt(qemu string) string {
	magic := make([]byte, 20) // Until the field machine.
	copy(magic, elf.ELFMAG)
	magic[elf.EI_CLASS], magic[elf.EI_DATA], magic[elf.EI_VERSION] = byte(a.class), byte(a.data), byte(elf.EV_CURRENT)
	magic[16], magic[18], magic[19] = byte(elf.ET_EXEC), byte(a.machine), byte(a.machine>>8)
	mask := []byte(strings.Repeat("\xff", len(magic)))
	mask[elf.EI_OSABI], mask[16] = 0, 0xfe // Both ET_EXEC and ET_DYN.
	escape := func(b []byte) (s string) {
		for _, c := range b {
			s += fmt.Sprintf(`\x%02x`, c)
		}
		return
	}
	return fmt.Sprintf(":pawaanpu-%s:M::%s:%s:%s:F", a.name, escape(magic), escape(mask), qemu)
}
