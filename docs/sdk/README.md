# Go SDK

    import pawaanpu "github.com/MottainaiCI/mottainai-pawaanpu/pkg/client"

`Dial` opens the connections of the three planes and the session. The client is
safe for concurrent use and must be closed.

| Field | Operations |
|---|---|
| `Runtime` | information, capabilities, resources, metrics, health |
| `Sessions` | current session, list and revoke (administrators) |
| `Workspaces` | create, get, list, update, usage, destroy |
| `Execution` | start, status, list, wait, cancel, signal, metadata |
| `Filesystem` | stat, list, mkdir, remove, rename, chmod, chown, checksum, search |
| `Files`, `Archives` | content of files and directories, also as streams |
| `Transfers` | state and cancellation |
| `Secrets` | inject, attach, detach, status, revoke |
| `Logs`, `Events` | output and events, with position |
| `Terminal` | interactive terminals and stdin |

* **Endpoint**: a struct, or `pawaanpu.ParseEndpoint("tcp:host", "")` for the format
  of `pawaanpuctl`.
* **Deadlines**: the control operations without a deadline use `Options.Timeout`.
  A context interrupts every operation, also the transfers.
* **Reconnection**: every plane is restored independently. `Execution.Wait`, logs
  and events continue for `Options.ReconnectTimeout`. A terminal isn't restored:
  use `Attach` with `Terminal.Offset`.
* **Restart of the runtime**: `Options.OnSession` is called for the new session;
  the executions of the previous instance don't exist anymore.
* **Idempotency**: `Execution.Start`, `Workspaces.Create` and `Secrets.Inject` are
  repeated safely after a network failure. To repeat them from another process
  use `pawaanpu.WithIdempotencyKey(ctx, key)`.
* **Errors**: `*pawaanpu.Error` with code and reason, `pawaanpu.IsNotFound`,
  `IsAlreadyExists`, `IsExhausted`, `IsDeadline`, `IsUnauthenticated`.
* **Progress**: `pawaanpu.WithProgress` and `WithStarted` for the transfers.
* **Observability**: `Options.Logger`, the interceptors, and for OpenTelemetry

      import "github.com/MottainaiCI/mottainai-pawaanpu/pkg/integration/otel"
      otel.Instrument(&options)

  that is a separate package, so the SDK doesn't depend on OpenTelemetry.
