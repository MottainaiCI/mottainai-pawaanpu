# Protocol

The definitions are on `api/proto/v1` and don't depend on the Go SDK. The version
of the protocol is `1.0`: a runtime refuses a client with a different major
version.

## Sequence

1. Open a gRPC connection for every plane (control, data and events: 8443, 8444
   and 8445 on TCP; 5000, 5001 and 5002 on vsock) with TLS 1.3 and the client
   certificate. The connection of the data plane is needed only for the
   transfers.
2. `SessionService.OpenSession`, without metadata. The answer contains the id of
   the session, a token for every plane and the `renew_token`.
3. Send with all the other requests the metadata

   | Metadata | Value |
   |---|---|
   | `x-pawaanpu-session` | id of the session |
   | `x-pawaanpu-token` | token of the plane that receives the request |
   | `x-pawaanpu-idempotency-key` | optional, only for `Start`, `CreateWorkspace` and `InjectSecret`: for one hour the same request returns the same resource |

4. Before `expires_at` call `RenewSession` with the `renew_token`: it returns new
   tokens. A runtime that was restarted has a new `runtime_instance_id` and
   doesn't recognize the old sessions: open a new one.

## Transfers

1. Control plane: `PrepareUpload` or `PrepareFetch`. The answer contains the id,
   a token valid once, the compression selected and the size of the chunks.
2. Data plane: the stream, with the metadata `x-pawaanpu-transfer` and
   `x-pawaanpu-transfer-token` in addition to those of the plane.
3. The messages contain the bytes of the stream (for the archives a tar) after
   the compression. The last one is the `trailer`, with the SHA-256 and the size
   of these bytes. **Without the trailer an upload isn't published and a fetch
   is incomplete.**

## Logs and events

* `StreamExecutionLogs` returns chunks, gaps and at the end the exit code. After
  an interruption repeat it with `offset` = `next_offset` of the last message.
* `SubscribeEvents` returns a first heartbeat with the cursor, then events, gaps
  and heartbeats. After an interruption repeat it with `after` = last cursor.
* A gap means that some data is no longer available.

## Errors

The gRPC codes have their usual meaning; the details could contain an
`ErrorDetail` with the reason (`common/errors.proto`). A resource of another
client is `NOT_FOUND`; an operation denied by a policy is `PERMISSION_DENIED` with
`ERROR_REASON_POLICY`.

## Clients in other languages

TCP with mutual TLS is available everywhere; for the languages without vsock use
[pawaanpu-hostd](../integrations/remote.md). The examples of
`integrations/examples` open a session, create a workspace, execute a command and
follow its output:

| Language | Directory | Bindings |
|---|---|---|
| Go | `go` | SDK |
| Python | `python` | `generate.sh` (grpcio-tools), with the upload of a file |
| TypeScript | `typescript` | loaded at runtime (`@grpc/proto-loader`) |
| Rust | `rust` | `build.rs` (tonic) |

For Java use the plugin `protobuf-maven-plugin` with `protoc-gen-grpc-java` on
`api/proto`, and a channel for every plane:

```java
ChannelCredentials tls = TlsChannelCredentials.newBuilder()
    .keyManager(new File("alice.crt"), new File("alice.key"))
    .trustManager(new File("ca.crt")).build();
ManagedChannel control = Grpc.newChannelBuilderForAddress(host, 8443, tls).build();
OpenSessionResponse s = SessionServiceGrpc.newBlockingStub(control)
    .openSession(OpenSessionRequest.newBuilder().setProtocolVersion("1.0").build());

Metadata m = new Metadata();
m.put(Metadata.Key.of("x-pawaanpu-session", Metadata.ASCII_STRING_MARSHALLER), s.getSession().getId());
m.put(Metadata.Key.of("x-pawaanpu-token", Metadata.ASCII_STRING_MARSHALLER),
    s.getTokensList().stream().filter(t -> t.getPlane() == Plane.PLANE_CONTROL).findFirst().get().getToken());
WorkspaceServiceGrpc.WorkspaceServiceBlockingStub workspaces = WorkspaceServiceGrpc.newBlockingStub(control)
    .withInterceptors(MetadataUtils.newAttachHeadersInterceptor(m));
```

The key must be in the PKCS#8 format. The Java fragment is the only one that isn't
verified by the tests.

`tests/interoperability` executes the examples: prepare them (`generate.sh`, `npm
install`, `cargo build`) and use

    PAWAANPU_EXAMPLES=$PWD/integrations/examples go test ./tests/interoperability
