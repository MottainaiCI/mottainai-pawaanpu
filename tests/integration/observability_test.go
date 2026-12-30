/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package integration

import (
	"context"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/MottainaiCI/mottainai-pawaanpu/internal/config"
	pawaanpu "github.com/MottainaiCI/mottainai-pawaanpu/pkg/client"
	. "github.com/MottainaiCI/mottainai-pawaanpu/tests/testutil"

	collector "go.opentelemetry.io/proto/otlp/collector/trace/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type traces struct {
	collector.UnimplementedTraceServiceServer
	mu    sync.Mutex
	spans []string
}

func (s *traces) Export(_ context.Context, r *collector.ExportTraceServiceRequest) (*collector.ExportTraceServiceResponse, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, rs := range r.ResourceSpans {
		for _, ss := range rs.ScopeSpans {
			for _, sp := range ss.Spans {
				s.spans = append(s.spans, sp.String())
			}
		}
	}
	return &collector.ExportTraceServiceResponse{}, nil
}

func TestObservability(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	Must(t, err)
	received, srv := &traces{}, grpc.NewServer()
	collector.RegisterTraceServiceServer(srv, received)
	go srv.Serve(l)
	defer srv.Stop()

	r := Start(t, func(c *config.Config) {
		c.Metrics.Enabled, c.Metrics.Address = true, "127.0.0.1:0"
		c.Tracing.Endpoint, c.Tracing.Insecure = l.Addr().String(), true
	})
	c := r.Client("alice")
	ws := Workspace(t, c)
	Must(t, c.Archives.Upload(Context(t), ws, t.TempDir(), "d"))
	Output(t, c, Shell(t, c, ws, "echo not-a-label").ID)

	get := func() string {
		resp, err := http.Get("http://" + r.Agent.MetricsAddress() + "/metrics")
		Must(t, err)
		defer resp.Body.Close()
		data, err := io.ReadAll(resp.Body)
		Must(t, err)
		return string(data)
	}
	var m string
	Eventually(t, "metrics", func() bool {
		m = get()
		return strings.Contains(m, `pawaanpu_execution_duration_seconds_count{state="exited"} 1`)
	})
	for _, want := range []string{"pawaanpu_active_sessions 1", "pawaanpu_active_executions 0",
		`pawaanpu_transfer_duration_seconds_count{state="completed"} 1`, `pawaanpu_transfer_bytes_total{direction="received"}`,
		`pawaanpu_control_request_duration_seconds_count{code="OK",method="Start"} 1`, "pawaanpu_dropped_events_total 0",
		"pawaanpu_event_delivery_delay_seconds", "pawaanpu_workspace_disk_usage_bytes"} {
		if !strings.Contains(m, want) {
			t.Errorf("%s not found", want)
		}
	}
	if strings.Contains(m, ws) || strings.Contains(m, "alice") {
		t.Error("the metrics contain the names of the clients or the ids of the resources")
	}
	r.Stop() // It sends the last traces.
	received.mu.Lock()
	defer received.mu.Unlock()
	all := strings.Join(received.spans, "\n")
	if !strings.Contains(all, "ExecutionService/Start") || !strings.Contains(all, "UploadArchive") {
		t.Errorf("traces not received: %d", len(received.spans))
	}
	if strings.Contains(all, "not-a-label") {
		t.Error("the traces contain the commands")
	}
}

func TestIdempotency(t *testing.T) {
	r := Start(t, nil)
	c := r.Client("alice")
	ws := Workspace(t, c)
	ctx := pawaanpu.WithIdempotencyKey(Context(t), "job-1")
	o := pawaanpu.ExecutionOptions{WorkspaceID: ws, Command: []string{"sh", "-c", "echo x >> count"}}
	ids, wg := make([]string, 8), sync.WaitGroup{}
	for i := range ids {
		wg.Add(1)
		go func() {
			defer wg.Done()
			e, err := c.Execution.Start(ctx, o)
			if err != nil {
				t.Error(err)
				return
			}
			ids[i] = e.ID
		}()
	}
	wg.Wait()
	for _, id := range ids {
		if id != ids[0] {
			t.Fatalf("different executions %v", ids)
		}
	}
	_, err := c.Execution.Wait(ctx, ids[0])
	Must(t, err)
	var out strings.Builder
	Must(t, c.Files.Read(ctx, ws, "count", &out))
	if out.String() != "x\n" {
		t.Errorf("command executed more times: %q", out.String())
	}
	o.Command = []string{"true"}
	if _, err := c.Execution.Start(ctx, o); status.Code(err) != codes.FailedPrecondition {
		t.Errorf("key used by a different request: %v", err)
	}
	// The keys belong to the client.
	bob := r.Client("bob")
	o.WorkspaceID = Workspace(t, bob)
	if e, err := bob.Execution.Start(ctx, o); err != nil || e.ID == ids[0] {
		t.Errorf("unexpected result %v %v", e, err)
	}
	// Without a key every request creates a resource, and an error isn't
	// remembered.
	if Workspace(t, c) == Workspace(t, c) {
		t.Error("same workspace")
	}
	o.WorkspaceID = "ws-missing"
	key := pawaanpu.WithIdempotencyKey(Context(t), "job-2")
	if _, err := c.Execution.Start(key, o); !pawaanpu.IsNotFound(err) {
		t.Errorf("unexpected error %v", err)
	}
	if _, err := c.Execution.Start(key, o); !pawaanpu.IsNotFound(err) {
		t.Errorf("unexpected error %v", err)
	}
}
