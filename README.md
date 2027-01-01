# Mottainai Pawaanpu
[![LICENSE](https://img.shields.io/badge/license-GPL%20(%3E%3D3)-blue.svg)](https://spdx.org/licenses/GPL-3.0-or-later.html)

Remote execution runtime of the Mottainai ecosystem: a daemon that runs inside
a virtual machine, a container or a host and permits to an authorized client
to prepare a workspace, execute commands, follow their output and collect the
results. It's a standalone component: it requires neither Mottainai Server, nor
SSH, nor access to the hypervisor.

* [The name](#the-name)
* [How it works](#how-it-works)
* [Quick start](#quick-start)
* [APIs](#apis)
* [Access and policies](#access-and-policies)
* [Multiple listeners](#multiple-listeners)
* [Integrations](#integrations)
* [Security](#security)
* [Limits](#limits)
* [Development](#development)

## The name

**Pawaanpu** is the transliteration of the Japanese **パワーアンプ**
(*pawā anpu*), that means literally *power amplifier*:

| Katakana | Reading | Meaning |
|---|---|---|
| パワー | *pawā* | power |
| アンプ | *anpu* | amp, short for アンプリファイア (*anpurifaia*), amplifier |

In an audio system the preamplifier selects and controls the signal, while the
power amplifier doesn't decide what to play: it receives a small signal and
supplies the power that moves the speakers. This is the role of the project:
the client sends a small command over the control plane, and the runtime does
the heavy work with the resources of the machine where it's executed. What to
execute, where and when are decisions of who uses it.

The name follows *Mottainai* (もったいない), the Japanese expression of regret
for something wasted.

## How it works

### Three planes

The communication uses three planes. Every plane has its own listeners,
connections, tokens and limits, so a big transfer or a flood of logs doesn't
block a cancellation.

| Plane | Content | vsock | TCP | Unix socket |
|---|---|---|---|---|
| Control | sessions, workspaces, executions, metadata of the files, secrets, authorization of the transfers | 5000 | 8443 | `control.sock` |
| Data | content of archives and files | 5001 | 8444 | `data.sock` |
| Events | events, logs, terminals | 5002 | 8445 | `events.sock` |

```text
 client ──control──▶ sessions, workspaces, executions ─┐
        ──data─────▶ staging ──verify──▶ commit ───────┼─▶ workspace ◀── processes
        ◀─events──── events, logs, terminals ◀─────────┘
```

vsock is for the virtual machines (it doesn't need a network), TCP for the
remote hosts, the unix sockets for the local clients and the containers. The
same operations are available on all of them.

### Resources

* **Session**: opened by an authenticated client. It gives a token for every
  plane, valid only for that identity and that instance of the runtime. It
  expires if it isn't renewed; the SDK does it.
* **Workspace**: a directory with an owner, labels and an optional quota. All
  the paths of the APIs are relative to a workspace and can't leave it, neither
  through the symbolic links.
* **Execution**: a process with its group, started without a shell, with
  optional terminal, stdin, timeout and limits. Its output is stored by the
  runtime, so it doesn't depend on the clients connected.
* **Transfer**: an archive or a file. It's authorized on the control plane and
  executed on the data plane.
* **Secret**: a value kept in memory, available as a variable or as a file only
  for the executions that reference it.

Every resource belongs to the identity that created it. For the others it
doesn't exist, except for the identities in `access.admins`.

### Lifecycle

1. The client opens the three connections and the session.
2. It creates a workspace and prepares an upload: the runtime answers with an
   authorization valid only once. The data arrive in a staging area, they are
   validated (checksum, paths, links, devices, size, number of files) and only
   then published. An interrupted transfer doesn't leave partial files.
3. It starts an execution, that returns immediately, and follows logs and
   events. Every stream has an offset or a cursor: after an interruption it
   continues from there. What is no longer available is reported as a gap, it's
   never lost silently.
4. The execution ends as `EXITED` (with the exit code), `CANCELLED` (SIGTERM
   and, after the grace period, SIGKILL to the whole group), `TIMED_OUT` or
   `FAILED` (stopped by a limit of the runtime).
5. The client fetches the results and destroys the workspace. At the end of the
   session the executions are terminated or kept, according to the
   `session_policy`.

The creations accept an idempotency key: a request repeated after a network
failure returns the same resource and doesn't start a second process.

### Components

| Path | Content |
|---|---|
| `cmd/mottainai-pawaanpu` | daemon |
| `cmd/pawaanpuctl` | command line client, with the terminal UI `pawaanpuctl tui` |
| `cmd/pawaanpu-{gateway,mcp,relay,hostd}` | optional integrations |
| `api/proto/v1` | definition of the protocol |
| `pkg/client` | Go SDK (package `pawaanpu`) |
| `pkg/protocol` | generated code of the protocol |
| `pkg/archive`, `pkg/transport`, `pkg/pki` | archives ([tar-formers](https://github.com/geaaru/tar-formers)), transports and certificates |
| `pkg/integration` | registry, identities, event adapters and OpenTelemetry for the SDK |
| `internal` | implementation of the daemon (`agent`, `core`, `server`, `session`, `workspace`, `execution`, `transfers`, `logs`, `events`, `secrets`, `security`...) and of the integrations |
| `integrations` | separate modules (`pawaanpu-tunnel`, `pawaanpu-events`) and examples |

The daemon and the SDK don't import the integrations: a test verifies it.

## Quick start

    make build                            # or make, for all the programs
    sudo make install install-systemd     # or install-openrc
    sudo useradd --system --shell /sbin/nologin mottainai-pawaanpu

vsock and TCP require the certificates of the runtime and of the clients:

    pawaanpuctl pki -d pki ca
    pawaanpuctl pki -d pki server server build1.example.org 192.0.2.10
    pawaanpuctl pki -d pki client alice
    pawaanpuctl pki -d pki renew server alice --before 30d   # Later, with the same keys.

Copy `ca.crt`, `server.crt` and `server.key` to `/etc/mottainai-pawaanpu/tls`
on the machine of the runtime. `ca.key` must remain private: who owns it can
create a client. The name of a client certificate is the identity of the
client.

The configuration is optional: `configs/mottainai-pawaanpu.yml` contains all
the options with the default values, to write on
`/etc/mottainai-pawaanpu/config.yml`. By default vsock and the unix sockets
are enabled, TCP is disabled. `mottainai-pawaanpu print` validates the
configuration and shows the values in use.

    export PAWAANPU_ENDPOINT=vsock:105 PAWAANPU_CERT=pki/alice.crt \
      PAWAANPU_KEY=pki/alice.key PAWAANPU_CA=pki/ca.crt

    pawaanpuctl health
    ws=$(pawaanpuctl workspace create build)
    pawaanpuctl upload $ws ./sources sources
    pawaanpuctl run $ws -- make -C sources
    pawaanpuctl fetch $ws sources/dist ./dist
    pawaanpuctl workspace remove $ws

    # The same with a temporary workspace.
    pawaanpuctl run --workspace-from ./sources -- make

    # Interactive shell, on a temporary workspace or on an existing one.
    # Ctrl-] leaves it running, pawaanpuctl attach returns to it.
    pawaanpuctl shell
    pawaanpuctl shell $ws

To use more runtimes, save every connection in a profile:

    pawaanpuctl profile create build1 tcp:build1.example.org \
      --cert pki/alice.crt --key pki/alice.key --ca pki/ca.crt
    pawaanpuctl -p build1 health

The profiles are in `~/.config/mottainai/pawaanpuctl-profiles.yml`, with the
paths of the certificates. The options of the command line have the precedence
over the profile, that replaces the variables of the connection.

To find an image for the virtual machines of `pawaanpu-hostd`, on the servers
with the protocol simplestreams, and to write its flavor:

    pawaanpuctl remote list
    pawaanpuctl image list ubuntu: 24.04
    pawaanpuctl image flavor ubuntu:24.04

The remotes `images` and `ubuntu` are always available. To use another server, add it and
write its name before the colon:

    pawaanpuctl remote add myserver https://images.example.org
    pawaanpuctl image list myserver:

The added remotes are in `~/.config/mottainai/pawaanpuctl-remotes.yml`.

`pawaanpu-hostd` downloads and prepares the images when it starts, and refuses the machines of
a flavor until its image is ready (`FLAVOR_NOT_READY`, column STATE of `guest flavors`). To
prepare them before its start, with the same user:

    pawaanpu-hostd prepare -c /etc/mottainai-pawaanpu/hostd.yml

The Getting Started page of the Mottainai site has the same steps with their output.

The endpoint is `vsock:<cid>`, `tcp:<host>`, `unix:<directory>` or, for the
sockets with a TLS profile, `unix-tls:<directory>`.

`tests/e2e/smoke.sh` verifies a running runtime with the same variables.

## APIs

### gRPC

The native protocol, on the three planes. See [docs/protocol](docs/protocol/README.md)
for the sequence of the calls and the clients in other languages.

| Plane | Service | RPCs |
|---|---|---|
| Control | `RuntimeService` | `GetInfo`, `GetVersion`, `GetCapabilities`, `GetSystemInfo`, `GetMetrics`, `Health` |
| Control | `SessionService` | `OpenSession`, `GetSession`, `RenewSession`, `CloseSession`, `ListSessions` |
| Control | `WorkspaceService` | `CreateWorkspace`, `GetWorkspace`, `ListWorkspaces`, `UpdateWorkspace`, `DestroyWorkspace`, `GetWorkspaceUsage` |
| Control | `ExecutionService` | `Start`, `Status`, `List`, `Wait`, `Cancel`, `Signal`, `GetExecutionMetadata` |
| Control | `FilesystemControlService` | `Stat`, `ListDirectory`, `CreateDirectory`, `Remove`, `Rename`, `Chmod`, `Chown`, `Checksum`, `ReadLink`, `Search` |
| Control | `TransferControlService` | `PrepareUpload`, `PrepareFetch`, `GetTransferStatus`, `ListTransfers`, `CancelTransfer` |
| Control | `SecretService` | `InjectSecret`, `AttachSecret`, `DetachSecret`, `RevokeSecret`, `ListSecretReferences`, `GetSecretStatus` |
| Data | `ArchiveTransferService` | `UploadArchive`, `FetchArchive` |
| Data | `FileTransferService` | `UploadFile`, `FetchFile` |
| Events | `EventService` | `SubscribeEvents`, `ReplayEvents`, `WatchExecution`, `WatchWorkspace`, `WatchTransfer`, `WatchRuntime` |
| Events | `LogService` | `StreamExecutionLogs`, `GetExecutionLogs`, `StreamRuntimeLogs` |
| Events | `TerminalService` | `AttachTerminal`, `AttachProcess` |

### Go SDK

```go
tls, err := pawaanpu.ClientTLS("alice.crt", "alice.key", "ca.crt", "")
client, err := pawaanpu.Dial(ctx, pawaanpu.Endpoint{Transport: "vsock", CID: 105},
	pawaanpu.Options{TLS: tls})
defer client.Close()

ws, err := client.Workspaces.Create(ctx, pawaanpu.WorkspaceOptions{Name: "build"})
err = client.Archives.Upload(ctx, ws.ID, "./sources", "sources")
e, err := client.Execution.Start(ctx, pawaanpu.ExecutionOptions{
	WorkspaceID: ws.ID, Command: []string{"make"}, WorkingDir: "sources"})
end, err := client.Logs.Copy(ctx, e.ID, os.Stdout, os.Stderr, nil)
err = client.Archives.Fetch(ctx, ws.ID, "sources/dist", "./dist")
```

The SDK renews the session and restores the connections of every plane. Logs
and events continue from the last message received. A transfer interrupted must
be repeated. See [docs/sdk](docs/sdk/README.md).

### Other interfaces

* REST, Server-Sent Events and WebSocket: [pawaanpu-gateway](docs/integrations/gateway.md).
* Model Context Protocol for the AI clients: [pawaanpu-mcp](docs/integrations/mcp.md).
* Metrics for Prometheus (`metrics.enabled`), traces with OTLP
  (`tracing.endpoint`) and audit log as JSON lines (`logging.audit`). None of
  them contains commands, paths or values of secrets.
* Logs on file (`logging.file`, `--log-file` of the other daemons), opened
  again on SIGHUP: see `contrib/logrotate`.

## Access and policies

Who can connect and what they can do are two separate options of every
transport:

```yaml
policies:
  build:
    allow: [workspace.*, execution.*, archive.*, filesystem.*]
    deny: [execution.attach]
  viewer:
    allow: [runtime.read, workspace.read, execution.read, execution.logs]

transports:
  tcp:
    enabled: true
    access:
      allowed: [alice, bob, monitor]    # who
      admins: [root]                    # who accesses to all the resources
      policy: build                     # what, for all...
      identities:
        - {name: monitor, policy: viewer}   # ...or for a client
```

Without a policy a client can execute all the operations on its resources. `deny`
wins over `allow`, and an unknown permission is an error of configuration. The
permissions are:

    runtime.read       runtime.logs        session.list
    workspace.create   workspace.read      workspace.update   workspace.destroy
    execution.start    execution.read      execution.cancel   execution.signal
    execution.logs     execution.attach
    filesystem.read    filesystem.write    archive.upload     archive.fetch
    secrets.inject     secrets.attach      secrets.read       secrets.revoke
    events.subscribe

A policy limits the APIs, not the processes: with `execution.start` a command can
read the files of the workspace also without `filesystem.read`. See
[docs/security](docs/security/README.md#policies).

## Multiple listeners

`transports` has a listener for each of vsock, TCP and unix. With `listeners` the
same runtime has as many others as needed, i.e. one for every integration, each one
with its three planes, addresses, TLS profile, limits and access rules:

```yaml
tls_profiles:
  default-mtls:
    delegation_ca: /etc/mottainai-pawaanpu/tls/delegation-ca.crt
  partner:
    mutual_auth: true
    cert: /etc/mottainai-pawaanpu/tls/server.crt
    key: /etc/mottainai-pawaanpu/tls/server.key
    client_ca: /etc/mottainai-pawaanpu/tls/partner-ca.crt

listeners:
  - name: gateway                   # Only the users of pawaanpu-gateway.
    transport: tcp
    bind_address: 10.0.0.5
    ports: {control: 9443, data: 9444, events: 9445}
    access: {allowed: ["delegated:*"], delegated_policy: build}
  - name: partner                   # Clients with the certificates of another CA.
    transport: tcp
    ports: {control: 10443, data: 10444, events: 10445}
    tls_profile: partner
    namespace: partner
    access: {policy: viewer, max_connections: 8}
  - name: ci                        # A local tool with its own user.
    transport: unix
    directory: /run/pawaanpu-ci
    owner: root:ci
    access: {allowed: ["1001"], policy: build}
```

With a `namespace` the identities become `partner/cert:alice`: they are different
clients from `cert:alice`, and the `admins` of the listener manage only the resources
of the namespace. It's mandatory if the CAs of the clients aren't the same for all
the listeners. See [docs/security](docs/security/README.md#listeners).

## Isolation of the workspaces

A profile of `isolation_profiles` gives to every workspace its files, processes, user,
network and limits. It's selected by the configuration, never by the client:

```yaml
isolation_profiles:
  closed: {mode: workspace, network: none}
  build:  {mode: workspace, network: proxy, proxy: {allow: [proxy.golang.org]}}
  ai:     {mode: workspace, network: "netns:ai"}      # Prepared with ip netns
listeners:
  - name: gateway
    transport: tcp
    ports: {control: 9443, data: 9444, events: 9445}
    access:
      allowed: ["delegated:*"]
      delegated_policy: build
      delegated_isolation: closed                     # Users of the gateway
      identities:
        - {name: "delegated:oidc:8f3a", policy: build, isolation: ai}
```

The profile of the identity wins over `delegated_isolation`, that wins over
`isolation`, the default of the listener. The workspace stores its profile, that
doesn't change after. If the machine doesn't support the isolation the commands are
refused. Details in [docs/security](docs/security/README.md#isolation).

A profile can also use a **rootfs** in place of the system of the machine. The rootfs is
shared and never modified: every workspace has its changes, so a task can install packages.
With `root: true` the commands are executed by the root of the rootfs, that is a user
without privileges on the machine. If the architecture of the rootfs isn't that of the
machine the programs are executed with a static `qemu-<arch>`.

```yaml
isolation_profiles:
  debian-arm64:
    network: proxy
    proxy: {allow: ["*.debian.org"]}
    rootfs: /srv/rootfs/debian-arm64
    root: true
    arch: arm64          # Optional: verified with the rootfs
transports:
  unix:
    access: {isolation: closed, isolation_allowed: [debian-arm64]}
```

If the machine reaches Internet only with a proxy, define it for the hosts of `allow`; those
of `allow_private` and of `no_proxy` are reached directly:

```yaml
isolation_proxy:
  upstream: http://proxy.company.lan:3128
  credentials_file: /etc/mottainai-pawaanpu/proxy.cred   # user:password, optional
  no_proxy: ["*.partner.example"]
```

The clients can select only the profiles of `isolation_allowed`:
`pawaanpuctl workspace create --isolation debian-arm64`. A client of `access.identities` can
have its own list, that replaces that of the listener: without the option it's that of the
listener, with `isolation_allowed: []` the client can use only its profile.

### Change the profiles without a restart

The profiles can also be files, `/etc/mottainai-pawaanpu/profiles/<name>.yml`, with the
same options. With `isolation_management: true` an administrator can manage them, also
from another machine:

```console
$> pawaanpuctl isolation list
$> pawaanpuctl isolation update debian --rootfs debian-13.2.tar.zst   # New system
$> pawaanpuctl isolation rollback debian                              # The previous system
$> pawaanpuctl isolation create team-go --from debian --memory 4G
$> pawaanpuctl isolation drain debian --clean                         # No new workspaces
$> pawaanpuctl isolation undrain debian
$> pawaanpuctl isolation remove team-go --clean
$> pawaanpuctl isolation reload                                       # After a manual change
```

* A change applies to the new workspaces. The existing ones keep their settings and their
  rootfs. With `--clean` they are removed when idle.
* The last `isolation_revisions` rootfs (default 2) are maintained in addition to that in
  use: `isolation revisions` shows them, `isolation rollback [--to N]` returns to one of
  them without changing the other options. `isolation update --revisions N` modifies the
  number for a profile. The others are deleted when no workspace uses them.
* `config.yml` is never written: the change of one of its profiles creates a file, that
  prevails. These profiles can be modified but not removed.
* Who can use a profile (`isolation`, `isolation_allowed`) is decided only by the
  configuration, with a restart.
* `network: host`, `netns:`, `allow_private`, `read_only`, `writable` and `mode: none`
  can be written only on the files, on the machine.

## Hooks

The daemon can execute scripts of the administrator, i.e. to create the network namespaces
of the profiles or to mount a rootfs:

```yaml
hooks:
  timeout: 1m
  start:
    - path: /usr/local/sbin/pawaanpu-net
    - {path: /usr/local/sbin/other, timeout: 5m, on_error: continue}
  stop:
    - path: /usr/local/sbin/pawaanpu-net
```

* `start` is executed at every start, also after a crash, before the listeners are opened.
  On error the daemon doesn't start, unless the script has `on_error: continue`.
* `stop` is executed when the executions are terminated, only after a complete start and
  not after a `kill -9`. Its errors are only on the log.
* A script receives `start` or `stop` as argument, with the variables `PAWAANPU_ACTION`,
  `PAWAANPU_CONFIG` (configuration file of the daemon), `PAWAANPU_STATE_DIR`,
  `PAWAANPU_RUNTIME_DIR` and `PAWAANPU_NETWORKS` (names of the networks of the profiles).
* It must be an executable file of root, or of the user of the daemon, not modifiable by
  others. The hooks can't be modified or executed with the API.

A complete example is in [integrations/examples/network](integrations/examples/network).

## Disposable virtual machines

`mottainai-pawaanpu provision` installs, before the start of the daemon, the certificates
supplied by the host with the `fw_cfg` device of QEMU (`opt/org.mottainai.pawaanpu/` with
`server.crt`, `server.key` and `ca.crt`). An image with the daemon and this command can be
used by mottainai-agent to create a virtual machine for every task. Enable
`pawaanpu-provision.service` (systemd) or `PAWAANPU_PROVISION="yes"` (OpenRC) only in these
images, and admit the client `mottainai-agent`.

## Integrations

All of them are optional and use the public SDK. `make integrations` builds the
commands, `make <command>` only one of them.

| Command | Use |
|---|---|
| [`pawaanpu-gateway`](docs/integrations/gateway.md) | REST API with mTLS, tokens or OIDC, registry of the runtimes |
| [`pawaanpu-mcp`](docs/integrations/mcp.md) | tools, resources and prompts for the AI clients |
| [`pawaanpu-relay`, `pawaanpu-tunnel`](docs/integrations/remote.md) | runtimes that can't receive connections |
| [`pawaanpu-tunnel forward`](docs/integrations/remote.md#forward) | access to a runtime through SSH, without other tools |
| [`pawaanpu-hostd`](docs/integrations/remote.md#pawaanpu-hostd) | guests of a hypervisor with a stable id, their hooks, virtual machines on request or persistent, drain and events |
| [`pawaanpu-events`](docs/integrations/events.md) | webhooks, OpenTelemetry, NATS, MQTT and Kafka |
| [examples](docs/integrations/cicd.md) | GitLab CI, GitHub Actions, Jenkins, OpenTofu, Ansible |

MottainaiCI uses the runtimes with the executor `pawaanpu` of its agent.

## Security

* TLS 1.3 with mutual authentication is mandatory on vsock and TCP. The unix
  sockets use the credentials of the process, by default only root and the user
  of the daemon, or the mutual TLS with `transports.unix.tls_profile`.
* Every plane has its own token, bound to the certificate. Every transfer
  requires also an authorization valid only once.
* The archives are validated before the extraction and published only if the
  checksum is valid.
* The secrets are kept in memory and written on a tmpfs only for the
  executions that use them. No API returns their value.
* **By default the executions aren't isolated from each other.** All of them use
  the same user (`execution.user`) and could access to the other workspaces of the
  same runtime. See [Isolation of the workspaces](#isolation-of-the-workspaces). The
  kernel remains shared: hostile code needs a dedicated virtual machine.

[docs/security](docs/security/README.md) describes the trust boundaries, also of
the integrations.

## Limits

* The daemon keeps the state of the executions in memory. When it's stopped or
  restarted it terminates the running commands, and the clients can no longer
  read the output and the exit code of the executions, also of those already
  completed. The workspaces and their files are on disk: they are available
  again after the restart.
* The quota of a workspace is verified on the uploads, not on the files
  written by the executions.
* The limits of memory, CPU and pids require the cgroups v2 and
  `execution.cgroup_parent`. Without the cgroups a process that creates its own
  session (`setsid`) isn't terminated with the execution.

## Development

    make                    # build all the programs
    make test               # as root it verifies also the change of user
    make test-integrations  # modules of the directory integrations
    make performance        # throughput and latency
    make proto              # generate pkg/protocol, it requires protoc
