# pawaanpu-gateway

REST API for more runtimes on a single HTTPS port. The API is described by
`GET /openapi.yaml` (`internal/gateway/openapi.yaml`); the configuration is
`configs/gateway.yml`.

## Authentication and delegation

The users authenticate with a client certificate, the token of a service account
or an OIDC access token (issuer, audience, expiration and scopes are verified).
Their credentials are never sent to the runtimes: for every user the gateway
signs a certificate with a duration of one hour (`delegation.lifetime`, at most 24h), and it
uses separate connections for each one. The streams and the terminals end with the
certificate of their connection: they must be opened again. On the runtime the owner of the resources is `delegated:<user>`, i.e.
`delegated:oidc:8f3a...`.

    pawaanpuctl pki -d delegation ca    # CA only for the gateway

On every runtime:

```yaml
tls_profiles:
  default-mtls:
    delegation_ca: /etc/mottainai-pawaanpu/tls/delegation-ca.crt
transports:
  tcp:
    access:
      allowed: ["delegated:*"]        # Only the users of the gateway.
      delegated_policy: build         # Max operations of all of them.
```

A delegated identity is never an administrator. The rules of `access` on the
gateway select the runtimes visible and the operations for every user, and the
policy of the runtime is applied in any case.

The runtime can select also the isolation of the workspaces from the name of the user,
with `delegated_isolation` or `identities` (see
[Isolation](../security/README.md#isolation)). `GET /api/v1/runtimes/{runtime}/isolation-profiles`
lists the profiles that the user can select; the gateway can't modify them.

## OIDC demo

`integrations/examples/oidc/oidc-demo.sh` starts on a computer, without root, the whole chain:
Dex as identity provider, the gateway and a runtime, with two users and a CI job.

    oidc-demo.sh up; oidc-demo.sh login alice; oidc-demo.sh build alice; oidc-demo.sh down --remove

## Example

    api=https://gateway.example.org:9443/api/v1/runtimes
    auth="Authorization: Bearer $TOKEN"

    ws=$(curl -sf -XPOST -H "$auth" $api/build-1/workspaces | jq -r .id)

    url=$(curl -sf -XPOST -H "$auth" -H 'Content-Type: application/json' \
      -d "{\"direction\": \"upload\", \"workspace_id\": \"$ws\"}" $api/build-1/transfers | jq -r .content_url)
    tar -C sources -czf - . | curl -sf -T - -H "$auth" -H 'Content-Encoding: gzip' https://gateway.example.org:9443$url

    x=$(curl -sf -XPOST -H "$auth" -H 'Content-Type: application/json' \
      -d "{\"workspace_id\": \"$ws\", \"command\": [\"make\"]}" $api/build-1/executions | jq -r .id)
    curl -sfN -H "$auth" -H 'Accept: text/plain' "$api/build-1/executions/$x/logs?follow=true"
    curl -sf -H "$auth" $api/build-1/executions/$x/wait | jq .exit_code

* The executions return 202 with their id and by default don't depend on the
  session of the gateway.
* The archives are never stored: they pass from the request to the runtime. An
  incomplete download is always an interrupted connection.
* Logs and events with `Accept: text/event-stream` are resumed with
  `Last-Event-ID`. After the event `end` of a log the client must close the stream.
* The terminal is a WebSocket, described on the OpenAPI document.
* An operation is `429` over the limits, `503` if the runtime isn't available and
  `404` also if the user can't see the resource.

The gateway has separate limits and separate connections to the runtime for every
plane, but the requests of a client could share a single HTTP/2 connection to the
gateway: it's not equivalent to the three native connections.

## Registry

The runtimes are static (`runtimes`) or registered by `pawaanpu-relay` and
`pawaanpu-hostd` with `PUT /api/v1/runtimes/{id}/registration`, repeated as
heartbeat. Only the `registrars` can do it, for the ids configured. A registration
can't replace a static runtime or that of another registrar, and the certificate
of a registered runtime must always have its id as name. It's a directory: the
choice of the runtime is of the client.
