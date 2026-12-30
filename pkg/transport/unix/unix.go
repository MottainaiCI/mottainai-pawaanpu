/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

// Package unix implements the unix socket transport with the authentication
// through the peer credentials.
package unix

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"time"

	sysunix "golang.org/x/sys/unix"
	"google.golang.org/grpc/credentials"
)

// AuthInfo contains the credentials of the process connected.
type AuthInfo struct {
	credentials.CommonAuthInfo
	UID, GID uint32
	PID      int32
}

func (AuthInfo) AuthType() string { return "unix-peercred" }

// Credentials are the gRPC credentials of the unix socket: the data don't
// leave the kernel, so the connection is considered private.
type Credentials struct{}

func NewCredentials() credentials.TransportCredentials { return &Credentials{} }

func peerInfo(conn net.Conn) (AuthInfo, error) {
	info := AuthInfo{CommonAuthInfo: credentials.CommonAuthInfo{
		SecurityLevel: credentials.PrivacyAndIntegrity}}
	inner := conn
	if w, ok := conn.(interface{ NetConn() net.Conn }); ok {
		inner = w.NetConn()
	}
	uc, ok := inner.(*net.UnixConn)
	if !ok {
		return info, errors.New("the connection is not a unix socket")
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return info, err
	}
	var cred *sysunix.Ucred
	var cerr error
	if err := raw.Control(func(fd uintptr) {
		cred, cerr = sysunix.GetsockoptUcred(int(fd), sysunix.SOL_SOCKET, sysunix.SO_PEERCRED)
	}); err != nil {
		return info, err
	}
	if cerr != nil {
		return info, cerr
	}
	info.UID, info.GID, info.PID = cred.Uid, cred.Gid, cred.Pid
	return info, nil
}

func (c *Credentials) ClientHandshake(_ context.Context, _ string, conn net.Conn) (net.Conn, credentials.AuthInfo, error) {
	info, err := peerInfo(conn)
	return conn, info, err
}

func (c *Credentials) ServerHandshake(conn net.Conn) (net.Conn, credentials.AuthInfo, error) {
	info, err := peerInfo(conn)
	return conn, info, err
}

func (c *Credentials) Info() credentials.ProtocolInfo {
	return credentials.ProtocolInfo{SecurityProtocol: "unix-peercred"}
}

func (c *Credentials) Clone() credentials.TransportCredentials { return &Credentials{} }

func (c *Credentials) OverrideServerName(string) error { return nil }

// Listen creates the socket. A socket left by a dead process is replaced,
// but not one still in use. uid and gid -1 are not modified.
func Listen(path string, mode os.FileMode, uid, gid int) (net.Listener, error) {
	if fi, err := os.Lstat(path); err == nil {
		if fi.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("%s exists and is not a socket", path)
		}
		if c, err := net.DialTimeout("unix", path, time.Second); err == nil {
			c.Close()
			return nil, fmt.Errorf("the socket %s is in use", path)
		}
		if err := os.Remove(path); err != nil {
			return nil, err
		}
	}
	// The socket is created on a private directory and moved when the
	// permissions are ready.
	tmp, err := os.MkdirTemp(filepath.Dir(path), ".sock-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmp)
	tmpSock := filepath.Join(tmp, "s")
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: tmpSock, Net: "unix"})
	if err != nil {
		return nil, err
	}
	l.SetUnlinkOnClose(false)
	err = os.Chmod(tmpSock, mode)
	if err == nil && (uid != -1 || gid != -1) {
		err = os.Chown(tmpSock, uid, gid)
	}
	if err == nil {
		err = os.Rename(tmpSock, path)
	}
	if err != nil {
		l.Close()
		return nil, err
	}
	return &listener{UnixListener: l, path: path}, nil
}

type listener struct {
	*net.UnixListener
	path string
}

func (l *listener) Addr() net.Addr { return &net.UnixAddr{Name: l.path, Net: "unix"} }

func (l *listener) Close() error {
	err := l.UnixListener.Close()
	if err == nil {
		os.Remove(l.path)
	}
	return err
}

// Dial connects to a socket.
func Dial(ctx context.Context, path string) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, "unix", path)
}
