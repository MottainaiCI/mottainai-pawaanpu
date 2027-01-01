# Security

## Trust boundaries

| Component | Sees the plain data | If it's compromised |
|---|---|---|
| Runtime | yes | everything that is executed on it |
| Relay, hostd | no: names of the runtimes, addresses and size of the traffic | it can interrupt the connections, not read or modify them |
| Gateway, remote MCP server | **yes**: the TLS of the client ends there | it can act as any of its users on the runtimes with its `delegation_ca`, with the limits of `delegated_policy`; it can't be an administrator or a client of `client_ca` |
| Events daemon | the events of its identity | it can read them |
| CA of the clients | - | who has the key can be any client |

* The delegation CA must be different from the CA of the clients. `delegated_policy`
  should permit only what the users of the gateway need.
* The runtime never trusts a request because it comes from a gateway or a relay: the
  certificate, the token of the plane, the ownership and the policy are always
  verified by the runtime.
* The validity of a client certificate is verified at each request, not only on the handshake.
  At its end the connections are closed and the sessions end, with their executions if their
  policy is `terminate`. The gateway and the MCP server replace their clients before that; a
  stream in progress ends with its certificate (`delegation.lifetime`).
* `RuntimeService.UpdateRevocationList` replaces the certificates revoked by the CA that
  issued that of the client. It requires only the signature of the CA, on a list newer than the
  current one, and it remains after a restart. `pawaanpu-hostd` uses it for its machines.
  The sessions of the certificates revoked end. The executions end too for the users in a
  signed extension of the list (`pki.CA.Revoke`), only in the namespaces of the listeners whose
  `client_ca` contains that CA: who sends the list can't choose the users.
* `RuntimeService.UpdateCertificate` extends the certificate of the server, with the same key and
  names. As above, only the signature of the CA that issued both the current one and the
  certificate of the client authorizes it.
* The services warn on their log when the certificate of a listener is near its end: from 30
  days before, or in the last third if it's shorter. Each new connection reads the files:
  a renewal (`pawaanpuctl pki renew`) doesn't need a restart. The gateway and the MCP server
  continue with the previous certificate if the files aren't valid.
* A daemon that isn't root executes the commands with its own user: they can read its keys. It
  writes a warning. Use it only for one client.
* An empty `allowed` admits every certificate of the client CA. With a gateway, use
  `allowed: ["delegated:*"]`, so the clients can't skip its rules.
* The flavors of hostd decide image, resources and arguments of QEMU: the clients select only
  their name. The disposable machines need `/dev/kvm` for the user of hostd. With
  `network: user` a machine can reach the networks of the host.
* The actions on the guests of hostd (`manage`) need instead a client certificate and an
  explicit rule. Who can stop a guest interrupts the work of all its users, and the scripts
  have the permissions of hostd on the hypervisor: use a dedicated user.
* Relay and hostd don't authenticate the clients: an unknown client can open a TLS
  connection up to the runtime, that refuses it. Limit the sources with a firewall
  if needed.
* All the operations of the gateway and of the MCP server are on their log with the
  user, and on the audit log of the runtime with the delegated identity.

## Policies

`allowed`, `admins` and the policies answer to different questions:

| Option | Question | Default |
|---|---|---|
| `access.allowed` | who can open a session on this transport? | every certificate of `client_ca`; for the unix sockets root and the user of the daemon |
| `access.policy`, `identities`, `delegated_policy` | which operations can they do? | all |
| `access.admins` | who can use the resources of the others? | nobody (uid 0 on the unix sockets) |

`allowed` alone is enough when all the clients of a transport can do the same things;
with the policies the same transport has clients with different permissions, i.e. a
monitor that can't start processes. An operation needs all of them: identity
admitted, permission of the policy and ownership of the resource. `admins` doesn't
give the permissions denied by a policy.

The policy is that of the listener that receives each request. The effective
permissions are on the answer of `GetSession`.

Attention to these combinations:

* `execution.start` permits to execute any command with the user of the executions, so
  also to read and write the files without `filesystem.*` and to send data on the
  network. A denial on the files or on the archives limits only the APIs.
* A client without `workspace.create` can use only the workspaces that already belong
  to its identity.
* Without limits a client can use all the sessions, executions, transfers and disk of
  the runtime. `limits.per_identity` defines its max resources, and
  `policies.<name>.limits` those of the clients of a policy. Over a limit the answer is
  `RESOURCE_EXHAUSTED`. An administrator of the whole runtime doesn't have them, one of
  a namespace does. They don't stop who opens connections without a certificate: for
  that there are `limits.per_connection.handshake_timeout`, `access.max_connections` and
  the firewall.
* A secret injected with a `workspace_id` can be used only in that workspace, and it's
  deleted with it. `replace` updates its value with the same id: the files of the running
  executions change atomically, their environment doesn't (`outdated_execution_ids`).
  `secrets.max_ttl` refuses a longer duration.
* `execution.start` with secrets needs also `secrets.attach`, and a process can print
  them.

## Listeners

A listener of `listeners` separates who arrives from an integration from the others:
its firewall rules, CA, policy and number of connections. The limits of the planes
(requests, transfers, subscribers), the user of the executions and the disk remain
those of the runtime.

* Without a `namespace` the same identity is the same client on all the listeners: it
  finds its workspaces, with the policy of the listener in use.
* With a `namespace` nothing is shared: neither the resources, nor the sessions, nor
  the state of the other listeners. An administrator of the namespace manages only it,
  and can't read the log of the runtime or change the owner of the files.
* Two listeners with the same `namespace` share its identities, so their CAs must
  issue the same names to the same clients.
* A namespace isn't a sandbox: without an [isolation profile](#isolation) the
  executions have the same user and can reach the files of the others.
* `allowed`, `admins` and `identities` contain the names without the namespace.

Health, logs and audit contain the name of the listener.

## Isolation

The daemon executes itself again for every command of an isolated workspace
(`internal/isolation`). This process has new mount, PID, IPC, UTS, cgroup and network
namespaces: it prepares the files, drops the privileges, starts the command and remains
as the init of the PID namespace. Its death kills all the other processes.

| Threat | Protection |
|---|---|
| Files of other workspaces, state, keys and sockets of the daemon | New root with only the system (read-only, `nosuid`, `nodev`), `/workspace`, `/tmp`, home, secrets of the execution and the paths of the profile |
| Processes of the machine | PID namespace, and a UID for every workspace from `execution.isolation_uid_start` |
| Privileges | No capabilities, also in the bounding set, `no_new_privs`, user namespaces refused |
| Kernel surface | seccomp: mount, namespaces, bpf, perf, keyring, modules, io_uring and the other architectures are refused |
| Host by vsock | `AF_VSOCK` refused by seccomp: a network namespace could not separate it |
| Network | `none`; `proxy`, with the names of the profile and the address verified after the resolution; `netns:<name>`; `host` |
| Resources | cgroup of the workspace, with those of its executions as children |

* The profile and the UID are in `workspace.json`, owned by root, and are the same from
  every listener. An identity that requires a profile can't use its previous workspaces
  without it.
* With `host`, or with a prepared network that reaches the machine, the commands can
  connect to its services and to its abstract unix sockets.
* The workspaces with the same `netns:<name>` share the network, and those with the same
  profile the paths of `writable`.
* Transfers, operations on the files and archives are executed by the daemon, that
  resolves the paths under the workspace (`os.Root`) and assigns the files to its UID.
* The kernel is shared, the disk space isn't limited by the cgroups, and the readable
  files of `/usr`, `/etc` and `/opt` remain readable.

### Rootfs

With the option `rootfs` the commands are in a user namespace with 65536 ids of the machine
used only by that workspace (`execution.isolation_rootfs_max` blocks after those of
`isolation_uid_count`).

* The rootfs is the lower layer of an overlay, read-only and with the ids mapped by an
  idmapped mount (Linux 5.19 or newer, on a filesystem that supports it). The upper layer is
  in the directory of the workspace. The overlay is mounted once, in a mount namespace that
  contains only it.
* In a container with a user namespace the overlay is mounted with `userxattr`, because the
  kernel refuses its attributes `trusted.*`. The commands can't write those attributes
  (`user.overlay.*`) through the overlay.
* The content of the rootfs is controlled by the commands. Everything of the machine is
  prepared as a detached mount before `pivot_root`, and the mount points are created after,
  when the links of the rootfs can't reach the machine.
* The last process before the command is started, and has loaded its libraries, before
  `pivot_root`: no code of the rootfs is executed before the restrictions.
* The root of the workspace has only the capabilities needed to install packages (owner and
  mode of the files, change of user, chroot), valid only on its ids. Mounts, namespaces,
  devices and the other denied system calls are the same of the other profiles.
* QEMU is registered in the binfmt_misc of the user namespace of the command (Linux 6.7 or
  newer) and not on the machine. The system calls of the emulated programs are filtered as
  those of the others. On amd64 the 32 bit programs are admitted only with a rootfs `386`.
* The rootfs must not contain secrets. Prepared by hand it must be modified only without active workspaces.
* The owners of the shared paths (`writable`) are shown as `nobody`.

### Upstream proxy

With `isolation_proxy` the hosts of `allow` are reached with the proxy of the network. The
names and the ports are verified before, but the addresses only if they are in the request:
the names are resolved by that proxy, that must refuse those of the internal network. The
credentials are never visible to the workspaces and never written on the logs. The daemon
never tries a direct connection if that proxy fails.

### Management of the profiles

With `isolation_management` the profiles are modified with the API (`internal/profiles`).

* The permissions `isolation.rootfs`, `isolation.write` and `isolation.drain` aren't
  contained in the pattern `*`, and a client without a policy doesn't have them. They
  belong to the policies that name them (`isolation.*`) and to the admins without a policy.
  The clients of a listener with a `namespace` can never manage the profiles.
* `isolation.read` shows only the profiles that the client can use. Paths, files and
  workspaces of the others are visible only to who manages them.
* The options that give access to the machine (`network` `host` and `netns:`,
  `allow_private`, `read_only`, `writable`, `mode: none`) are refused by the API. Also a
  profile that has them can't be the source of a new one.
* The API can't modify who uses a profile: `isolation` and `isolation_allowed` are only in
  the configuration.
* A rootfs is extracted by the daemon in a new directory, reachable only by root, with the
  limits of the archives. Devices aren't created, the links can't write outside, the
  attributes of the overlay are discarded. The programs of the archive are never executed.
  It's mounted with an overlay as a test, and only after it becomes the rootfs of the profile.
* The new file of the profile is written and then renamed. After a crash the profile is the
  previous or the new one; the partial data are removed at the start.
* Every operation is in the audit log, with an event `isolation.*`.

The tests are in `tests/security/isolation_test.go`, `profiles_test.go` and `rootfs_test.go`. They are skipped if the isolation
isn't available: `PAWAANPU_REQUIRE_ISOLATION=1` makes it an error.

## Archives

The runtime validates every archive before the extraction and publishes it only when
it's complete. The SDK applies the same rules to the archives received.

## Reports

Don't open a public issue for a vulnerability: write to the maintainers in
`AUTHORS`.
