/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package telemetry

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"time"

	"github.com/MottainaiCI/mottainai-pawaanpu/internal/version"

	"github.com/prometheus/client_golang/prometheus/promhttp"
	"go.opentelemetry.io/contrib/instrumentation/google.golang.org/grpc/otelgrpc"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracegrpc"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"google.golang.org/grpc/stats"
)

// Server is the HTTP server of the metrics.
type Server struct {
	http *http.Server
	addr string
}

// Serve starts the HTTP server. With a TLS configuration the clients need a
// certificate.
func (m *Metrics) Serve(address string, c *tls.Config, failed func(error)) (*Server, error) {
	l, err := net.Listen("tcp", address)
	if err != nil {
		return nil, err
	}
	s := &Server{addr: l.Addr().String()}
	if c != nil {
		l = tls.NewListener(l, c)
	}
	mux := http.NewServeMux()
	mux.Handle("GET /metrics", promhttp.HandlerFor(m.registry, promhttp.HandlerOpts{MaxRequestsInFlight: 4}))
	s.http = &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second,
		WriteTimeout: 30 * time.Second, IdleTimeout: time.Minute, MaxHeaderBytes: 16 << 10}
	go func() {
		if err := s.http.Serve(l); err != http.ErrServerClosed {
			failed(err)
		}
	}()
	return s, nil
}

func (s *Server) Address() string { return s.addr }

func (s *Server) Close() { s.http.Close() }

// Tracing exports the traces of the requests with OTLP over gRPC.
type Tracing struct{ provider *sdktrace.TracerProvider }

// NewTracing creates the exporter. The collector is contacted in background:
// its failures never block the requests.
func NewTracing(ctx context.Context, endpoint string, insecure bool, ratio float64, name, instance string) (*Tracing, error) {
	opts := []otlptracegrpc.Option{otlptracegrpc.WithEndpoint(endpoint)}
	if insecure {
		opts = append(opts, otlptracegrpc.WithInsecure())
	}
	exporter, err := otlptracegrpc.New(ctx, opts...)
	if err != nil {
		return nil, err
	}
	return &Tracing{provider: sdktrace.NewTracerProvider(
		sdktrace.WithBatcher(exporter),
		sdktrace.WithSampler(sdktrace.ParentBased(sdktrace.TraceIDRatioBased(ratio))),
		sdktrace.WithResource(resource.NewSchemaless(attribute.String("service.name", name),
			attribute.String("service.instance.id", instance), attribute.String("service.version", version.Version))))}, nil
}

// Handler returns the handler of the gRPC servers. The spans contain the
// methods and the codes, never the messages.
func (t *Tracing) Handler() stats.Handler {
	return otelgrpc.NewServerHandler(otelgrpc.WithTracerProvider(t.provider),
		otelgrpc.WithPropagators(propagation.TraceContext{}))
}

// Close sends the last traces.
func (t *Tracing) Close(ctx context.Context) { _ = t.provider.Shutdown(ctx) }
