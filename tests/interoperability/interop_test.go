/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

// Package interoperability verifies the protocol with clients that don't use
// the SDK, and the dependencies of the components.
package interoperability

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	pawaanpu "github.com/MottainaiCI/mottainai-pawaanpu/pkg/client"
	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/protocol"
	commonpb "github.com/MottainaiCI/mottainai-pawaanpu/pkg/protocol/v1/common"
	controlpb "github.com/MottainaiCI/mottainai-pawaanpu/pkg/protocol/v1/control"
	datapb "github.com/MottainaiCI/mottainai-pawaanpu/pkg/protocol/v1/data"
	eventspb "github.com/MottainaiCI/mottainai-pawaanpu/pkg/protocol/v1/events"
	. "github.com/MottainaiCI/mottainai-pawaanpu/tests/testutil"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"
)

// The sequence documented on docs/protocol/README.md, only with the generated
// code.
func TestProtocol(t *testing.T) {
	r := Start(t, nil)
	ctx, tls := Context(t), r.Options("raw").TLS
	dial := func(port uint32) *grpc.ClientConn {
		c, err := grpc.NewClient(fmt.Sprintf("127.0.0.1:%d", port), grpc.WithTransportCredentials(credentials.NewTLS(tls)))
		Must(t, err)
		t.Cleanup(func() { c.Close() })
		return c
	}
	control, data, events := dial(r.Ports.Control), dial(r.Ports.Data), dial(r.Ports.Events)
	s, err := controlpb.NewSessionServiceClient(control).OpenSession(ctx, &controlpb.OpenSessionRequest{ProtocolVersion: "1.0"})
	Must(t, err)
	tokens := map[commonpb.Plane]string{}
	for _, k := range s.Tokens {
		tokens[k.Plane] = k.Token
	}
	with := func(p commonpb.Plane, more ...string) grpc.CallOption {
		return grpc.PerRPCCredentials(meta{s.Session.Id, tokens[p], more})
	}
	cp, dp, ep := with(commonpb.Plane_PLANE_CONTROL), commonpb.Plane_PLANE_DATA, with(commonpb.Plane_PLANE_EVENTS)
	w, err := controlpb.NewWorkspaceServiceClient(control).CreateWorkspace(ctx, &controlpb.CreateWorkspaceRequest{}, cp)
	Must(t, err)
	content := []byte("#!/bin/sh\necho interop\nexit 5\n")
	p, err := controlpb.NewTransferControlServiceClient(control).PrepareUpload(ctx, &controlpb.PrepareUploadRequest{WorkspaceId: w.Workspace.Id,
		Destination: "x.sh", Kind: controlpb.TransferKind_TRANSFER_KIND_FILE, Compression: commonpb.Compression_COMPRESSION_NONE, FileMode: 0755}, cp)
	Must(t, err)
	up, err := datapb.NewFileTransferServiceClient(data).UploadFile(ctx, with(dp, protocol.MetadataTransfer, p.Transfer.Id, protocol.MetadataTransferToken, p.TransferToken))
	Must(t, err)
	Must(t, up.Send(&datapb.UploadChunk{Payload: &datapb.UploadChunk_Data{Data: content}}))
	sum := sha256.Sum256(content)
	Must(t, up.Send(&datapb.UploadChunk{Payload: &datapb.UploadChunk_Trailer{Trailer: &datapb.Trailer{Sha256: hex.EncodeToString(sum[:]), Size: uint64(len(content))}}}))
	_, err = up.CloseAndRecv()
	Must(t, err)
	x, err := controlpb.NewExecutionServiceClient(control).Start(ctx, &controlpb.StartRequest{WorkspaceId: w.Workspace.Id, Command: []string{"./x.sh"}}, cp)
	Must(t, err)
	l, err := eventspb.NewLogServiceClient(events).StreamExecutionLogs(ctx, &eventspb.StreamExecutionLogsRequest{ExecutionId: x.Execution.Id, Follow: true}, ep)
	Must(t, err)
	out, code := "", int32(-1)
	for {
		m, err := l.Recv()
		if err == io.EOF {
			break
		}
		Must(t, err)
		out += string(m.GetChunk().GetData())
		if m.GetEnd() != nil {
			code = m.GetEnd().ExitCode
		}
	}
	if out != "interop\n" || code != 5 {
		t.Errorf("unexpected result %q %d", out, code)
	}
	// The version is negotiated.
	_, err = controlpb.NewSessionServiceClient(control).OpenSession(ctx, &controlpb.OpenSessionRequest{ProtocolVersion: "99.0"})
	if c := status.Code(err); c != codes.FailedPrecondition && c != codes.InvalidArgument && c != codes.Unimplemented {
		t.Errorf("unexpected answer for an unknown version: %v", err)
	}
}

type meta struct {
	session, token string
	more           []string
}

func (m meta) GetRequestMetadata(ctx context.Context, _ ...string) (map[string]string, error) {
	ans := map[string]string{protocol.MetadataSession: m.session, protocol.MetadataToken: m.token}
	for i := 0; i < len(m.more); i += 2 {
		ans[m.more[i]] = m.more[i+1]
	}
	return ans, nil
}

func (meta) RequireTransportSecurity() bool { return true }

// The SDK works on every transport available here. With PAWAANPU_VSOCK=1 the
// loopback of the kernel is used also for vsock (tests/integration).
func TestTransports(t *testing.T) {
	r := Start(t, nil)
	for name, e := range map[string]pawaanpu.Endpoint{"tcp": r.TCP(), "unix": r.Unix()} {
		o := r.Options("alice")
		if name == "unix" { // The identity is that of the process.
			o.TLS = nil
		}
		c := r.Dial(e, o)
		if out, _ := Output(t, c, Shell(t, c, Workspace(t, c), "echo "+name).ID); out != name+"\n" {
			t.Errorf("%s: unexpected output %q", name, out)
		}
	}
}

// Examples of integrations/examples, already built on the directory
// PAWAANPU_EXAMPLES (see docs/protocol/README.md).
func TestExamples(t *testing.T) {
	r := Start(t, nil)
	cert, key := r.Files("example")
	env := append(os.Environ(), "PAWAANPU_CERT="+cert, "PAWAANPU_KEY="+key, "PAWAANPU_CA="+r.CA(), "PAWAANPU_SERVER_NAME=127.0.0.1",
		fmt.Sprintf("PAWAANPU_PORTS=%d,%d,%d", r.Ports.Control, r.Ports.Data, r.Ports.Events), "BUILD_TOKEN=s3cr3t")
	execute := func(t *testing.T, dir string, args ...string) {
		t.Helper()
		cmd := exec.CommandContext(Context(t), args[0], args[1:]...)
		cmd.Dir, cmd.Env = dir, env
		out, err := cmd.CombinedOutput()
		if cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != 7 || !strings.Contains(string(out), "from the runtime") {
			t.Errorf("unexpected result (%v): %s", err, out)
		}
		// Every example removes its workspace.
		l, err := r.Client("example").Workspaces.List(Context(t))
		Must(t, err)
		if len(l) != 0 {
			t.Errorf("%d workspaces not removed", len(l))
		}
	}
	command := []string{"--", "sh", "-c", "echo from the runtime; exit 7"}
	t.Run("go", func(t *testing.T) {
		bin := filepath.Join(t.TempDir(), "example")
		out, err := exec.Command("go", "build", "-o", bin, "../../integrations/examples/go").CombinedOutput()
		if err != nil {
			t.Fatalf("%s: %s", err, out)
		}
		execute(t, ".", append([]string{bin, "tcp:127.0.0.1", t.TempDir(), t.TempDir()}, command...)...)
	})
	dir := os.Getenv("PAWAANPU_EXAMPLES")
	if dir == "" {
		t.Skip("PAWAANPU_EXAMPLES not defined: the other languages aren't verified")
	}
	python := os.Getenv("PYTHON")
	if python == "" {
		python = "python3"
	}
	t.Run("python", func(t *testing.T) {
		execute(t, dir+"/python", append([]string{python, "example.py", "127.0.0.1"}, command...)...)
	})
	t.Run("typescript", func(t *testing.T) {
		execute(t, dir+"/typescript", append([]string{"npx", "tsx", "example.ts", "127.0.0.1"}, command...)...)
	})
	t.Run("rust", func(t *testing.T) {
		execute(t, dir+"/rust", append([]string{"target/debug/pawaanpu-example", "127.0.0.1"}, command...)...)
	})
}

// The daemon, its client and the SDK don't depend on the integrations.
func TestDependencies(t *testing.T) {
	const module = "github.com/MottainaiCI/mottainai-pawaanpu/"
	forbidden := []string{module + "internal/gateway", module + "internal/mcp", module + "internal/relay", module + "internal/hostd",
		module + "internal/integration", module + "internal/eventsd", module + "internal/forward", module + "pkg/integration", module + "integrations",
		"github.com/MottainaiCI/ssh-compose", "github.com/MottainaiCI/mottainai-server", "github.com/modelcontextprotocol", "github.com/coreos/go-oidc", "github.com/coder/websocket",
		"github.com/nats-io", "github.com/twmb/franz-go", "github.com/eclipse/paho", "k8s.io", "helm.sh", "libvirt", "github.com/lxc"}
	sdk := []string{module + "internal/agent", module + "internal/core", module + "internal/server", "go.opentelemetry.io/otel/sdk", "github.com/prometheus"}
	for pkg, more := range map[string][]string{"cmd/mottainai-pawaanpu": nil, "cmd/pawaanpuctl": nil, "pkg/client": sdk} {
		out, err := exec.Command("go", "list", "-deps", module+pkg).Output()
		Must(t, err)
		for _, d := range strings.Fields(string(out)) {
			// The commands guest use the client of the hosts, without other dependencies.
			if pkg == "cmd/pawaanpuctl" && d == module+"pkg/integration/host" {
				continue
			}
			for _, f := range append(more, forbidden...) {
				if strings.HasPrefix(d, f) {
					t.Errorf("%s depends on %s", pkg, d)
				}
			}
		}
	}
}
