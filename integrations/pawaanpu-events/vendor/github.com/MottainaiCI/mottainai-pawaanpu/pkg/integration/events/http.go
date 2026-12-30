/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package events

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	eventspb "github.com/MottainaiCI/mottainai-pawaanpu/pkg/protocol/v1/events"
)

// Headers of the webhooks, with the format of Standard Webhooks.
const (
	HeaderID        = "Webhook-Id"
	HeaderTimestamp = "Webhook-Timestamp"
	HeaderSignature = "Webhook-Signature"
)

const minSecret = 24

// HTTPOptions of the sinks that use HTTP.
type HTTPOptions struct {
	URL   string
	TLS   *tls.Config
	Token string // Bearer, optional.
	// Secret signs the webhooks. At least 24 bytes.
	Secret []byte
}

type httpSink struct {
	HTTPOptions
	client      *http.Client
	contentType string
	encode      func(*Message) ([]byte, error)
}

// CheckURL admits only TLS, or the local addresses.
func CheckURL(address string, secure ...string) error {
	u, err := url.Parse(address)
	if err != nil || u.Host == "" {
		return fmt.Errorf("invalid URL %q", address)
	}
	for _, s := range secure {
		if u.Scheme == s {
			return nil
		}
	}
	if ip := net.ParseIP(u.Hostname()); ip != nil && ip.IsLoopback() {
		return nil
	}
	return fmt.Errorf("URL of %s without TLS: use %s", u.Host, strings.Join(secure, " or "))
}

func newHTTP(o HTTPOptions) (*httpSink, error) {
	if err := CheckURL(o.URL, "https"); err != nil {
		return nil, err
	}
	return &httpSink{HTTPOptions: o, client: &http.Client{
		Transport: &http.Transport{TLSClientConfig: o.TLS, ForceAttemptHTTP2: true, MaxIdleConnsPerHost: 2, IdleConnTimeout: 90 * time.Second},
		// The signature and the token are only for the address configured.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}

// NewWebhook sends every event with a POST, signed to verify the sender and
// to refuse the replays.
func NewWebhook(o HTTPOptions) (Sink, error) {
	if len(o.Secret) < minSecret {
		return nil, fmt.Errorf("the secret of the webhook must have at least %d bytes", minSecret)
	}
	s, err := newHTTP(o)
	if err != nil {
		return nil, err
	}
	s.contentType, s.encode = "application/cloudevents+json", func(m *Message) ([]byte, error) { return json.Marshal(m) }
	return s, nil
}

func sign(secret []byte, id, timestamp string, body []byte) string {
	h := hmac.New(sha256.New, secret)
	fmt.Fprintf(h, "%s.%s.", id, timestamp)
	h.Write(body)
	return "v1," + base64.StdEncoding.EncodeToString(h.Sum(nil))
}

// Verify is for the receivers of the webhooks. It verifies the signature and
// that the message isn't older than the tolerance (default 5m). To be protected
// from the replays, and from the duplicates, a receiver must also ignore the
// ids already received during that time.
func Verify(secret []byte, h http.Header, body []byte, tolerance time.Duration) error {
	if tolerance <= 0 {
		tolerance = 5 * time.Minute
	}
	ts := h.Get(HeaderTimestamp)
	n, err := strconv.ParseInt(ts, 10, 64)
	if err != nil {
		return errors.New("invalid timestamp")
	}
	want := sign(secret, h.Get(HeaderID), ts, body)
	valid := false
	for _, s := range strings.Fields(h.Get(HeaderSignature)) {
		valid = valid || hmac.Equal([]byte(s), []byte(want))
	}
	if !valid {
		return errors.New("invalid signature")
	}
	if d := time.Since(time.Unix(n, 0)); d > tolerance || d < -tolerance {
		return errors.New("message too old")
	}
	return nil
}

func (s *httpSink) Send(ctx context.Context, m *Message) error {
	body, err := s.encode(m)
	if err != nil {
		return Permanent(err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.URL, bytes.NewReader(body))
	if err != nil {
		return Permanent(err)
	}
	req.Header.Set("Content-Type", s.contentType)
	req.Header.Set("User-Agent", "pawaanpu-events")
	if s.Token != "" {
		req.Header.Set("Authorization", "Bearer "+s.Token)
	}
	if s.Secret != nil {
		ts := strconv.FormatInt(time.Now().Unix(), 10)
		req.Header.Set(HeaderID, m.ID)
		req.Header.Set(HeaderTimestamp, ts)
		req.Header.Set(HeaderSignature, sign(s.Secret, m.ID, ts, body))
	}
	resp, err := s.client.Do(req)
	if err != nil {
		var u *url.Error
		if errors.As(err, &u) { // The URL could contain credentials.
			err = u.Err
		}
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	err = fmt.Errorf("answer %s", resp.Status)
	switch c := resp.StatusCode; {
	case c/100 == 2:
		return nil
	case c == http.StatusTooManyRequests || c == http.StatusServiceUnavailable:
		if n, perr := strconv.Atoi(resp.Header.Get("Retry-After")); perr == nil && n > 0 {
			return retryAfter{err, time.Duration(n) * time.Second}
		}
		return err
	case c == http.StatusRequestTimeout || c == http.StatusTooEarly || c/100 == 5,
		c == http.StatusUnauthorized || c == http.StatusForbidden || c == http.StatusNotFound:
		// Also the errors of configuration, that can be solved.
		return err
	}
	return Permanent(err)
}

func (s *httpSink) Close() error { s.client.CloseIdleConnections(); return nil }

// NewOTLP sends the events as log records to an OpenTelemetry collector with
// OTLP/HTTP. The URL is that of the logs, i.e. https://collector:4318/v1/logs.
func NewOTLP(o HTTPOptions) (Sink, error) {
	o.Secret = nil
	s, err := newHTTP(o)
	if err != nil {
		return nil, err
	}
	s.contentType, s.encode = "application/json", encodeOTLP
	return s, nil
}

func encodeOTLP(m *Message) ([]byte, error) {
	type object = map[string]interface{}
	attribute := func(k, v string) object { return object{"key": k, "value": object{"stringValue": v}} }
	severity, text := 9, "INFO"
	switch m.Severity {
	case eventspb.Severity_SEVERITY_WARNING:
		severity, text = 13, "WARN"
	case eventspb.Severity_SEVERITY_ERROR:
		severity, text = 17, "ERROR"
	}
	attributes := []object{attribute("event.name", m.Type), attribute("pawaanpu.event.id", m.ID)}
	if e := m.Event; e != nil {
		for k, v := range map[string]string{"workspace": e.WorkspaceId, "execution": e.ExecutionId, "transfer": e.TransferId} {
			if v != "" {
				attributes = append(attributes, attribute("pawaanpu."+k+".id", v))
			}
		}
	}
	return json.Marshal(object{"resourceLogs": []object{{
		"resource": object{"attributes": []object{attribute("service.name", "mottainai-pawaanpu"), attribute("service.instance.id", m.Runtime)}},
		"scopeLogs": []object{{"scope": object{"name": "pawaanpu-events"}, "logRecords": []object{{
			"timeUnixNano":         strconv.FormatInt(m.Time.UnixNano(), 10),
			"observedTimeUnixNano": strconv.FormatInt(time.Now().UnixNano(), 10),
			"severityNumber":       severity, "severityText": text, "body": object{"stringValue": string(m.Data)}, "attributes": attributes}}}}}}})
}
