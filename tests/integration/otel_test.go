/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package integration

import (
	"testing"

	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/integration/otel"
	. "github.com/MottainaiCI/mottainai-pawaanpu/tests/testutil"

	"go.opentelemetry.io/contrib/instrumentation/google.golang.org/grpc/otelgrpc"
	"go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
)

func TestClientInstrumentation(t *testing.T) {
	r := Start(t, nil)
	exp := tracetest.NewInMemoryExporter()
	o := r.Options("alice")
	otel.Instrument(&o, otelgrpc.WithTracerProvider(trace.NewTracerProvider(trace.WithSyncer(exp))))
	c := r.Dial(r.TCP(), o)
	_, err := c.Runtime.Info(Context(t))
	Must(t, err)
	for _, s := range exp.GetSpans() {
		if s.Name == "mottainai.pawaanpu.v1.control.RuntimeService/GetInfo" {
			return
		}
	}
	names := []string{}
	for _, s := range exp.GetSpans() {
		names = append(names, s.Name)
	}
	t.Errorf("span not found: %v", names)
}
