# pawaanpu-mcp

Model Context Protocol server for the AI clients. The configuration is
`configs/mcp.yml`.

* `pawaanpu-mcp stdio`: one local client, with a client certificate of the runtime.

      {"mcpServers": {"pawaanpu": {"command": "pawaanpu-mcp", "args": ["stdio", "-c", "/home/alice/.config/pawaanpu/mcp.yml"]}}}

* `pawaanpu-mcp http`: Streamable HTTP on `/mcp`, with the authentication and the
  [delegation](gateway.md#authentication-and-delegation) of the gateway. With OIDC
  the clients find the provider from the metadata of the resource (RFC 9728).
  Every request is authenticated; there are no sessions.

## Tools

| Group | Tools |
|---|---|
| Virtual machines (with `hosts`) | `vm_flavors`, `vm_create`, `vm_list`, `vm_status`, `vm_renew`, `vm_destroy`; with `persistent_vms` also `vm_drain`, `vm_undrain`, `vm_power` |
| Runtime | `runtime_list`, `runtime_info`, `runtime_health`, `runtime_capabilities` |
| Workspace | `isolation_list`, `workspace_create`, `workspace_list`, `workspace_info`, `workspace_usage`, `workspace_destroy` |
| Execution | `exec_start`, `exec_status`, `exec_wait`, `exec_list`, `exec_logs`, `exec_cancel`, `exec_signal` |
| Files | `file_list`, `file_search`, `file_stat`, `file_checksum`, `file_read`, `file_write`, `file_patch`, `file_remove` |
| Transfers | `archive_upload`, `archive_fetch`, `transfer_status`, `transfer_cancel` |
| Secrets | `secret_list_references`, `secret_status`, `secret_attach`, `secret_detach`, `secret_revoke` |

The tools `vm_*` use the [flavors of pawaanpu-hostd](remote.md#machines-on-request). The
machine is a runtime visible only to its user, also after a restart of the server.
`vm_create` returns after the start, or with the state `creating` over `limits.wait`: then
use `vm_status`. The host sees the certificate of the user, that with the HTTP transport is
delegated (`manage.delegation_ca`), and applies its rules.

The machines shared with the user are available too. Without `persistent_vms: true` the
persistent ones can be used but not created, removed, stopped or put in drain.
`workspace_create` is refused on a machine in drain, and with an isolation profile in
drain. `isolation_list` shows the profiles that can be used and their state. The profiles
aren't modified with the MCP server.

A client sees only the tools permitted by its rules and by the option `tools`; the
permissions are verified again on every call, by the server and by the runtime.
The runtime is always explicit (`runtime_id`).

* `exec_start` returns immediately. `exec_wait` has a max duration and can be
  repeated: the clients that don't support asynchronous notifications work in the
  same way. The task extension of MCP isn't available on the Go SDK in use.
* Files, logs and lists have a limit. `exec_logs` returns the last part of the
  output, or a page from an offset.
* The archives don't pass through the conversation. A local client can use only the
  directories in `local.roots`; a remote one receives the request to send to the
  gateway with its own credentials.
  The links that go outside of these directories are refused, also if another process
  creates them during a transfer. The links with an absolute path are always refused.
* With `pawaanpu-mcp http` a request in progress, i.e. `exec_wait`, ends when the
  credentials of the user expire (`UNAUTHENTICATED`). The executions already started
  continue: their limit is the `timeout_seconds` of `exec_start` or the policy of the runtime.
* The secrets are only references: they are created by other clients with the same
  identity, also for only one workspace (`workspace_id`). **A client that can execute commands with a secret can also print it**:
  use credentials with few permissions and a short duration.

The resources `pawaanpu://runtimes/...` contain the state of runtimes, workspaces,
executions, logs and transfers, never the files. The prompts are templates for
common operations and don't give any permission.

The output of a command is data that could contain instructions written by others
(prompt injection). Limit the consequences with the rules: an
[isolation profile](../security/README.md#isolation) for the identities of the AI
clients (`delegated_isolation`), runtimes dedicated to them, only the tools needed, and the confirmation of the client for the
tools that modify something (they are marked as destructive).
