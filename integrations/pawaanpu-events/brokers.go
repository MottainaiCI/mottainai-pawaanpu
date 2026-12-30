/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

// Package brokers contains the sinks of pawaanpu-events for the message
// brokers. It's a separate module: neither the runtime nor its SDK depend on
// their libraries.
package brokers

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"

	"github.com/MottainaiCI/mottainai-pawaanpu/internal/eventsd"
	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/integration/events"

	mqtt "github.com/eclipse/paho.mqtt.golang"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
	"github.com/twmb/franz-go/pkg/kerr"
	"github.com/twmb/franz-go/pkg/kgo"
	"github.com/twmb/franz-go/pkg/sasl/scram"
)

const contentType = "application/cloudevents+json"

// Builders returns all the sinks.
func Builders() map[string]eventsd.Builder {
	ans := maps.Clone(eventsd.Builders)
	ans["nats"], ans["mqtt"], ans["kafka"] = newNATS, newMQTT, newKafka
	return ans
}

func check(s *eventsd.Sink) error {
	if s.Topic == "" {
		return errors.New("the topic is mandatory")
	}
	return nil
}

type natsSink struct {
	s    *eventsd.Sink
	conn *nats.Conn
	js   jetstream.JetStream
}

func newNATS(s *eventsd.Sink) (events.Sink, error) {
	if err := errors.Join(check(s), events.CheckURL(s.URL, "tls")); err != nil {
		return nil, err
	}
	o := []nats.Option{nats.Name("pawaanpu-events"), nats.MaxReconnects(-1), nats.RetryOnFailedConnect(true),
		// Without a buffer an event isn't considered sent when it's only in memory.
		nats.ReconnectBufSize(-1)}
	if s.CA != "" || s.Cert != "" {
		t, err := s.TLS()
		if err != nil {
			return nil, err
		}
		o = append(o, nats.Secure(t))
	}
	password, err := eventsd.Secret(s.PasswordFile)
	if err != nil {
		return nil, err
	}
	token, err := eventsd.Secret(s.TokenFile)
	if err != nil {
		return nil, err
	}
	if s.Username != "" {
		o = append(o, nats.UserInfo(s.Username, password))
	} else if token != "" {
		o = append(o, nats.Token(token))
	}
	n := &natsSink{s: s}
	if n.conn, err = nats.Connect(s.URL, o...); err != nil {
		return nil, err
	}
	if s.JetStream {
		if n.js, err = jetstream.New(n.conn); err != nil {
			n.conn.Close()
			return nil, err
		}
	}
	return n, nil
}

func (n *natsSink) Send(ctx context.Context, m *events.Message) error {
	data, err := json.Marshal(m)
	if err != nil {
		return events.Permanent(err)
	}
	msg := &nats.Msg{Subject: n.s.TopicFor(m), Data: data, Header: nats.Header{"Content-Type": {contentType}}}
	msg.Header.Set(jetstream.MsgIDHeader, m.ID) // JetStream discards the duplicates.
	if n.js != nil {
		_, err = n.js.PublishMsg(ctx, msg)
		return err
	}
	if err := n.conn.PublishMsg(msg); err != nil {
		return err
	}
	return n.conn.FlushWithContext(ctx)
}

func (n *natsSink) Close() error { n.conn.Close(); return nil }

type mqttSink struct {
	s      *eventsd.Sink
	client mqtt.Client
}

func newMQTT(s *eventsd.Sink) (events.Sink, error) {
	if err := errors.Join(check(s), events.CheckURL(s.URL, "ssl", "tls", "mqtts", "wss")); err != nil {
		return nil, err
	}
	t, err := s.TLS()
	if err != nil {
		return nil, err
	}
	password, err := eventsd.Secret(s.PasswordFile)
	if err != nil {
		return nil, err
	}
	host, _ := os.Hostname()
	o := mqtt.NewClientOptions().AddBroker(s.URL).SetTLSConfig(t).SetUsername(s.Username).SetPassword(password).
		SetClientID(fmt.Sprintf("pawaanpu-events-%s-%s-%d", host, s.Name, os.Getpid())).
		SetConnectRetry(true).SetAutoReconnect(true).SetOrderMatters(true)
	m := &mqttSink{s: s, client: mqtt.NewClient(o)}
	m.client.Connect() // It continues in background.
	return m, nil
}

func (q *mqttSink) Send(ctx context.Context, m *events.Message) error {
	data, err := json.Marshal(m)
	if err != nil {
		return events.Permanent(err)
	}
	if !q.client.IsConnectionOpen() {
		return errors.New("broker not connected")
	}
	t := q.client.Publish(q.s.TopicFor(m), 1, false, data) // QoS 1: at least once.
	select {
	case <-t.Done():
		return t.Error()
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (q *mqttSink) Close() error { q.client.Disconnect(250); return nil }

type kafkaSink struct {
	s      *eventsd.Sink
	client *kgo.Client
}

func newKafka(s *eventsd.Sink) (events.Sink, error) {
	if err := check(s); err != nil {
		return nil, err
	}
	if len(s.URLs) == 0 {
		return nil, errors.New("the brokers (urls) are mandatory")
	}
	o := []kgo.Opt{kgo.SeedBrokers(s.URLs...), kgo.ClientID("pawaanpu-events"), kgo.ProducerBatchMaxBytes(1 << 20)}
	secure := s.CA != "" || s.Cert != ""
	for _, u := range s.URLs { // Without TLS only the local brokers.
		if err := events.CheckURL("kafka://" + u); err != nil {
			secure = true
		}
	}
	if secure {
		t, err := s.TLS()
		if err != nil {
			return nil, err
		}
		o = append(o, kgo.DialTLSConfig(t))
	}
	if s.Username != "" {
		password, err := eventsd.Secret(s.PasswordFile)
		if err != nil {
			return nil, err
		}
		o = append(o, kgo.SASL(scram.Auth{User: s.Username, Pass: password}.AsSha512Mechanism()))
	}
	c, err := kgo.NewClient(o...)
	return &kafkaSink{s, c}, err
}

func (k *kafkaSink) Send(ctx context.Context, m *events.Message) error {
	data, err := json.Marshal(m)
	if err != nil {
		return events.Permanent(err)
	}
	// The key keeps the order of the events of a runtime.
	err = k.client.ProduceSync(ctx, &kgo.Record{Topic: k.s.TopicFor(m), Key: []byte(m.Runtime), Value: data,
		Headers: []kgo.RecordHeader{{Key: "content-type", Value: []byte(contentType)}, {Key: "id", Value: []byte(m.ID)}}}).FirstErr()
	if errors.Is(err, kerr.MessageTooLarge) {
		return events.Permanent(err)
	}
	return err
}

func (k *kafkaSink) Close() error { k.client.Close(); return nil }
