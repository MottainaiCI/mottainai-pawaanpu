/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

// Package otel adds the OpenTelemetry instrumentation to the clients of the
// SDK. It's a separate package, so the SDK doesn't depend on OpenTelemetry.
package otel

import (
	pawaanpu "github.com/MottainaiCI/mottainai-pawaanpu/pkg/client"

	"go.opentelemetry.io/contrib/instrumentation/google.golang.org/grpc/otelgrpc"
	"google.golang.org/grpc"
)

// Instrument adds the traces and the metrics of the RPCs to the options of a
// client, by default with the global providers. The context of the trace is
// propagated to the runtime, that continues it if its tracing is enabled. The
// messages, that could contain secrets, are never recorded.
func Instrument(o *pawaanpu.Options, opts ...otelgrpc.Option) {
	o.DialOptions = append(o.DialOptions, grpc.WithStatsHandler(otelgrpc.NewClientHandler(opts...)))
}
