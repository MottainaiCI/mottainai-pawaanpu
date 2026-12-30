# pawaanpu-events

It forwards the events of the runtimes to external systems. The configuration is
`configs/events.yml`; the command is on the module `integrations/pawaanpu-events`, and the
webhooks are available also as a library (`pkg/integration/events`).

The messages have the JSON format of CloudEvents 1.0:

```json
{"specversion": "1.0", "id": "run-cf77e8a7ab1ccfec0aaa:42", "source": "pawaanpu://runtimes/build-1",
 "type": "io.mottainai.pawaanpu.execution.exited", "subject": "exe-f3f7b0759a7748d660b4",
 "time": "2026-12-29T08:44:25.85Z", "datacontenttype": "application/json", "data": {}}
```

* The events come from the events plane, that remains the only source. Every sink has
  its queue, retries and position (`state_dir`). When a sink isn't available the
  queue stops growing and the events remain on the runtime; if they expire the sink
  receives a message with type `io.mottainai.pawaanpu.gap`. The executions are never
  slowed down.
* The delivery is at-least-once and in order. A duplicate has the same `id`: NATS
  JetStream discards it, the other consumers must ignore it.
* The events contain names and ids, never the values of the secrets.

| Type | Delivered when | Authentication |
|---|---|---|
| `webhook` | the answer is 2xx | HMAC signature, bearer token, client certificate |
| `otlp` | the answer is 2xx (log records, OTLP/HTTP) | bearer token, client certificate |
| `nats` | JetStream confirms, or the server received it | user, token, client certificate |
| `mqtt` | the broker confirms (QoS 1) | user, client certificate |
| `kafka` | all the replicas confirm | SASL SCRAM-SHA-512, client certificate |

The addresses that aren't local need TLS.

`hosts` adds the events of one or more [pawaanpu-hostd](remote.md#events), with source
`pawaanpu://hosts/<name>`: the machines created, removed or restarted and the requests refused.
To receive those of all the users the action `events` is necessary on the host.

## Webhooks

The headers follow Standard Webhooks: `Webhook-Id`, `Webhook-Timestamp` and
`Webhook-Signature` = `v1,base64(HMAC-SHA256(secret, id + "." + timestamp + "." + body))`,
where the secret is the content of `secret_file`. A receiver must verify the
signature, refuse the old timestamps and ignore the ids already received:
`integrations/examples/webhook` does it with `events.Verify`.

A 4xx answer discards the event, except 401, 403, 404, 408, 425 and 429, that are
repeated like the 5xx.
