/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package brokers

import (
	"context"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/MottainaiCI/mottainai-pawaanpu/internal/config"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/eventsd"
	pawaanpu "github.com/MottainaiCI/mottainai-pawaanpu/pkg/client"
	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/integration/events"
	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/integration/registry"
	. "github.com/MottainaiCI/mottainai-pawaanpu/tests/testutil"

	paho "github.com/eclipse/paho.mqtt.golang"
	mochi "github.com/mochi-mqtt/server/v2"
	"github.com/mochi-mqtt/server/v2/hooks/auth"
	"github.com/mochi-mqtt/server/v2/listeners"
	"github.com/nats-io/nats-server/v2/server"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
	"github.com/twmb/franz-go/pkg/kfake"
	"github.com/twmb/franz-go/pkg/kgo"
)

// The events of a real runtime arrive to every broker.
func TestBrokers(t *testing.T) {
	ctx := Context(t)
	// NATS with JetStream.
	ns, err := server.NewServer(&server.Options{Host: "127.0.0.1", Port: -1, JetStream: true, StoreDir: t.TempDir(), NoLog: true, NoSigs: true})
	Must(t, err)
	ns.Start()
	defer ns.Shutdown()
	if !ns.ReadyForConnections(10 * time.Second) {
		t.Fatal("NATS not ready")
	}
	nc, err := nats.Connect(ns.ClientURL())
	Must(t, err)
	defer nc.Close()
	js, err := jetstream.New(nc)
	Must(t, err)
	st, err := js.CreateStream(ctx, jetstream.StreamConfig{Name: "PW", Subjects: []string{"pawaanpu.>"}})
	Must(t, err)
	// MQTT.
	ms := mochi.New(&mochi.Options{Logger: slog.New(slog.DiscardHandler)})
	Must(t, ms.AddHook(new(auth.AllowHook), nil))
	ml := listeners.NewTCP(listeners.Config{ID: "t", Address: "127.0.0.1:0"})
	Must(t, ms.AddListener(ml))
	Must(t, ms.Serve())
	defer ms.Close()
	received := make(chan paho.Message, 100)
	mc := paho.NewClient(paho.NewClientOptions().AddBroker("tcp://" + ml.Address()).SetClientID("test"))
	tk := mc.Connect()
	tk.Wait()
	Must(t, tk.Error())
	defer mc.Disconnect(0)
	tk = mc.Subscribe("pawaanpu/#", 1, func(_ paho.Client, m paho.Message) { received <- m })
	tk.Wait()
	Must(t, tk.Error())
	// Kafka.
	kc, err := kfake.NewCluster(kfake.NumBrokers(1), kfake.SeedTopics(1, "events"))
	Must(t, err)
	defer kc.Close()

	rt := Start(t, func(c *config.Config) { c.Transports.TCP.Access.Admins = []string{"events"} })
	cfg := eventsd.Config{RuntimeCA: rt.CA(), StateDir: t.TempDir(), Runtimes: []registry.Runtime{{ID: "vm1",
		Endpoint: registry.Endpoint{Transport: "tcp", Host: "127.0.0.1", Ports: registry.Ports(rt.Ports), ServerName: "127.0.0.1"}}},
		Sinks: []eventsd.Sink{
			{Name: "nats", Type: "nats", URL: ns.ClientURL(), Topic: "pawaanpu.{runtime}.{type}", JetStream: true, Types: []string{"workspace.*"}},
			{Name: "mqtt", Type: "mqtt", URL: "tcp://" + ml.Address(), Topic: "pawaanpu/{runtime}/{type}", Types: []string{"workspace.*"}},
			{Name: "kafka", Type: "kafka", URLs: kc.ListenAddrs(), Topic: "events", Types: []string{"workspace.*"}},
		}}
	cfg.Cert, cfg.Key = rt.Files("events")
	d, err := eventsd.New(cfg, Builders(), slog.New(slog.DiscardHandler))
	Must(t, err)
	dctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { d.Run(dctx); close(done) }()
	Eventually(t, "connections", func() bool {
		for _, s := range d.Stats() {
			if !s.Connected {
				return false
			}
		}
		return true
	})
	// The workspace belongs to another client: the daemon is an administrator.
	w, err := rt.Client("alice").Workspaces.Create(ctx, pawaanpu.WorkspaceOptions{Name: "x"})
	Must(t, err)
	verify := func(name string, data []byte) {
		t.Helper()
		var m events.Message
		Must(t, json.Unmarshal(data, &m))
		if m.Subject != w.ID || !strings.HasPrefix(m.Type, events.TypePrefix+"workspace.") {
			t.Errorf("%s: unexpected event %s", name, data)
		}
	}
	cons, err := st.CreateConsumer(ctx, jetstream.ConsumerConfig{AckPolicy: jetstream.AckExplicitPolicy})
	Must(t, err)
	nm, err := cons.Next(jetstream.FetchMaxWait(10 * time.Second))
	if err != nil {
		t.Logf("state: %+v", d.Stats())
	}
	Must(t, err)
	verify("nats", nm.Data())
	if !strings.HasPrefix(nm.Subject(), "pawaanpu.vm1.workspace.") {
		t.Errorf("unexpected subject %s", nm.Subject())
	}
	select {
	case m := <-received:
		verify("mqtt", m.Payload())
	case <-time.After(10 * time.Second):
		t.Error("MQTT message not received")
	}
	k, err := kgo.NewClient(kgo.SeedBrokers(kc.ListenAddrs()...), kgo.ConsumeTopics("events"), kgo.ConsumeResetOffset(kgo.NewOffset().AtStart()))
	Must(t, err)
	defer k.Close()
	f := k.PollFetches(ctx)
	Must(t, f.Err())
	if f.NumRecords() == 0 {
		t.Fatal("Kafka record not received")
	}
	verify("kafka", f.Records()[0].Value)
	// A sink not available doesn't interrupt the executions nor the others.
	ns.Shutdown()
	c := rt.Client("alice")
	if out, code := Output(t, c, Shell(t, c, w.ID, "echo ok").ID); out != "ok\n" || code != 0 {
		t.Errorf("unexpected result %q %d", out, code)
	}
	before := d.Stats()["vm1/kafka"].Delivered
	Workspace(t, c)
	Eventually(t, "kafka", func() bool { return d.Stats()["vm1/kafka"].Delivered > before })
	Eventually(t, "retries", func() bool { return d.Stats()["vm1/nats"].Retries > 0 })
	cancel()
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		t.Error("the daemon doesn't stop")
	}
}

// The remote brokers need TLS.
func TestTLSMandatory(t *testing.T) {
	for _, s := range []eventsd.Sink{{Type: "nats", URL: "nats://example.com:4222", Topic: "x"}, {Type: "mqtt", URL: "tcp://example.com:1883", Topic: "x"},
		{Type: "nats", URL: "tls://example.com:4222"}, {Type: "kafka", Topic: "x"}} {
		if sink, err := Builders()[s.Type](&s); err == nil {
			sink.Close()
			t.Errorf("%+v accepted", s)
		}
	}
}
