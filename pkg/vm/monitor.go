/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package vm

import (
	"encoding/json"
	"net"
	"os"
	"sync/atomic"
	"syscall"
	"time"
)

// monitorFD is the descriptor of the monitor inside QEMU, the first after the
// standard ones. A path could be too long for a socket.
const monitorFD = "3"

// monitor is the connection to QEMU of a persistent machine, with the QMP
// protocol.
type monitor struct {
	conn  net.Conn
	guest atomic.Bool   // The system of the machine asked the shutdown.
	done  chan struct{} // Closed at the end of the connection.
}

// newMonitor returns the monitor and the side of QEMU, that must be closed
// after its start.
func newMonitor() (*monitor, *os.File, error) {
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, nil, err
	}
	own, qemu := os.NewFile(uintptr(fds[0]), "monitor"), os.NewFile(uintptr(fds[1]), "monitor")
	defer own.Close()
	c, err := net.FileConn(own)
	if err != nil {
		qemu.Close()
		return nil, nil, err
	}
	m := &monitor{conn: c, done: make(chan struct{})}
	m.execute("qmp_capabilities") // Before it the other commands are refused.
	go m.read()
	return m, qemu, nil
}

func (m *monitor) read() {
	defer close(m.done)
	for d := json.NewDecoder(m.conn); ; {
		var v struct {
			Event string `json:"event"`
			Data  struct {
				Guest bool `json:"guest"`
			} `json:"data"`
		}
		if d.Decode(&v) != nil {
			return
		}
		if v.Event == "SHUTDOWN" {
			m.guest.Store(v.Data.Guest)
		}
	}
}

func (m *monitor) execute(command string) {
	_ = m.conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, _ = m.conn.Write([]byte(`{"execute":"` + command + `"}` + "\n"))
}

func (m *monitor) close() { m.conn.Close() }
