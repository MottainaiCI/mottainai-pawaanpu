//go:build !linux || (!amd64 && !arm64)

/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package isolation

import (
	"errors"
	"os"
	"os/exec"
	"syscall"
)

var errArch = errors.New("the isolation is available only on linux amd64 and arm64")

// Process is not available on this architecture.
type Process struct{}

func Prepare(*exec.Cmd, *Command, *os.File, *os.File) (*Process, error) { return nil, errArch }
func (*Process) Started() error                                         { return errArch }
func (*Process) Close()                                                 {}
func (*Process) Status() (syscall.WaitStatus, bool)                     { return 0, false }

func Probe(string, uint32, uint32) error { return errArch }
func ProbeUsers(uint32, uint32) error    { return errArch }

func mountRoot(*Spec, string) (*os.File, error) { return nil, errArch }
func cloneRoot(*os.File) (*os.File, error)      { return nil, errArch }

func newNetns(func() error) (*os.File, error) { return nil, errArch }
func openNetns(string) (*os.File, error)      { return nil, errArch }
