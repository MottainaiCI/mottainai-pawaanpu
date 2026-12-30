/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

// Package telemetry contains the optional exporters of metrics and traces.
package telemetry

import (
	"path"
	"strings"
	"time"

	eventspb "github.com/MottainaiCI/mottainai-pawaanpu/pkg/protocol/v1/events"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"google.golang.org/grpc/codes"
)

// State is a snapshot of the counters of the runtime.
type State struct {
	Sessions, Executions, Transfers, Subscribers, Terminals, Workspaces int
	Staging, Received, Sent, LogBytes                                   uint64
}

// Metrics are the metrics of the daemon. The labels never contain the names
// chosen by the clients. A nil value ignores the observations.
type Metrics struct {
	registry  *prometheus.Registry
	requests  *prometheus.HistogramVec
	execution *prometheus.HistogramVec
	transfer  *prometheus.HistogramVec
	delay     prometheus.Histogram
	dropped   prometheus.Counter
	authFail  *prometheus.CounterVec
	usage     prometheus.Gauge
}

type stateCollector struct {
	read  func() State
	descs []*prometheus.Desc
}

func (c *stateCollector) Describe(ch chan<- *prometheus.Desc) {
	for _, d := range c.descs {
		ch <- d
	}
}

func (c *stateCollector) Collect(ch chan<- prometheus.Metric) {
	s := c.read()
	gauge := func(i int, v float64, labels ...string) {
		ch <- prometheus.MustNewConstMetric(c.descs[i], prometheus.GaugeValue, v, labels...)
	}
	for i, n := range []int{s.Sessions, s.Executions, s.Transfers, s.Subscribers, s.Terminals, s.Workspaces} {
		gauge(i, float64(n))
	}
	gauge(6, float64(s.Staging))
	gauge(7, float64(s.LogBytes))
	for d, n := range map[string]uint64{"received": s.Received, "sent": s.Sent} {
		ch <- prometheus.MustNewConstMetric(c.descs[8], prometheus.CounterValue, float64(n), d)
	}
}

// NewMetrics creates the metrics. read returns the state of the runtime.
func NewMetrics(read func() State) *Metrics {
	desc := func(name, help string, labels ...string) *prometheus.Desc {
		return prometheus.NewDesc("pawaanpu_"+name, help, labels, nil)
	}
	histogram := func(name, help string, buckets []float64, labels ...string) *prometheus.HistogramVec {
		return prometheus.NewHistogramVec(prometheus.HistogramOpts{Name: "pawaanpu_" + name, Help: help, Buckets: buckets}, labels)
	}
	long := []float64{.1, .5, 1, 5, 15, 60, 300, 900, 3600, 14400}
	m := &Metrics{registry: prometheus.NewRegistry(),
		requests:  histogram("control_request_duration_seconds", "Duration of the control requests.", prometheus.ExponentialBuckets(.0005, 3, 10), "method", "code"),
		execution: histogram("execution_duration_seconds", "Duration of the executions.", long, "state"),
		transfer:  histogram("transfer_duration_seconds", "Duration of the transfers.", long, "state"),
		delay: prometheus.NewHistogram(prometheus.HistogramOpts{Name: "pawaanpu_event_delivery_delay_seconds",
			Help: "Time between the creation and the delivery of an event.", Buckets: prometheus.ExponentialBuckets(.0005, 4, 9)}),
		dropped: prometheus.NewCounter(prometheus.CounterOpts{Name: "pawaanpu_dropped_events_total",
			Help: "Events lost by the slow subscribers."}),
		authFail: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "pawaanpu_authentication_failures_total",
			Help: "Requests refused for the credentials or for the policy."}, []string{"plane", "transport", "code"}),
		usage: prometheus.NewGauge(prometheus.GaugeOpts{Name: "pawaanpu_workspace_disk_usage_bytes",
			Help: "Disk space used by all the workspaces, updated every 5 minutes."}),
	}
	m.registry.MustRegister(m.requests, m.execution, m.transfer, m.delay, m.dropped, m.authFail, m.usage,
		collectors.NewGoCollector(), collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}),
		&stateCollector{read: read, descs: []*prometheus.Desc{
			desc("active_sessions", "Sessions open."), desc("active_executions", "Executions running."),
			desc("active_transfers", "Transfers in progress."), desc("active_event_subscribers", "Subscribers of events and logs."),
			desc("active_terminals", "Terminals attached."), desc("workspaces", "Workspaces."),
			desc("staging_bytes", "Disk space reserved by the uploads in progress."), desc("log_spool_bytes", "Size of the logs of the executions."),
			desc("transfer_bytes_total", "Bytes of the data plane.", "direction")}})
	return m
}

// Request observes the end of a request.
func (m *Metrics) Request(plane, transport, method string, code codes.Code, d time.Duration) {
	if m == nil {
		return
	}
	if code == codes.Unauthenticated || code == codes.PermissionDenied {
		m.authFail.WithLabelValues(plane, transport, code.String()).Inc()
	}
	if plane == "control" {
		m.requests.WithLabelValues(path.Base(method), code.String()).Observe(d.Seconds())
	}
}

// Finished observes the end of an execution or of a transfer.
func (m *Metrics) Finished(resource, state string, d time.Duration) {
	if m == nil {
		return
	}
	switch resource {
	case "execution":
		m.execution.WithLabelValues(state).Observe(d.Seconds())
	case "transfer":
		m.transfer.WithLabelValues(state).Observe(d.Seconds())
	}
}

// Delivered observes the delay of an event.
func (m *Metrics) Delivered(e *eventspb.Event) {
	if m != nil {
		m.delay.Observe(time.Since(e.Timestamp.AsTime()).Seconds())
	}
}

// Dropped counts the events lost by a subscriber.
func (m *Metrics) Dropped(n uint64) {
	if m != nil {
		m.dropped.Add(float64(n))
	}
}

// Usage sets the disk space of the workspaces.
func (m *Metrics) Usage(bytes uint64) {
	if m != nil {
		m.usage.Set(float64(bytes))
	}
}

// StateName converts the name of a protobuf state to a label.
func StateName(s, prefix string) string { return strings.ToLower(strings.TrimPrefix(s, prefix)) }
