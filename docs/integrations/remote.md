# Remote connectivity

In all the cases the TLS between client and runtime is end-to-end: who forwards
the connections sees only the name of the runtime (SNI) and the encrypted bytes,
and the runtime authenticates the original client. The name on the certificate of
the runtime must be its id:

    pawaanpuctl pki -d pki server edge-1 edge-1 edge-1.relay.example.org

    pawaanpuctl -e tcp:edge-1.relay.example.org health
    pawaanpuctl -e tcp:192.0.2.1 --server-name edge-1 health    # Without the DNS

The three planes always remain separate, with their limits and failures.

## Reverse tunnel

For a runtime behind a NAT or a firewall. `pawaanpu-tunnel`, near the runtime,
opens three SSH connections, one for every plane, to `pawaanpu-relay`
(`configs/relay.yml`), that accepts the clients.

    ssh-keygen -t ed25519 -N '' -f /etc/mottainai-pawaanpu/relay/ssh_host_ed25519_key   # Relay
    pawaanpu-relay -c /etc/mottainai-pawaanpu/relay.yml

    pawaanpu-tunnel reverse relay --remotes-confdir /etc/mottainai-pawaanpu/ssh  # Runtime

`pawaanpu-tunnel` is a single binary: it doesn't need `ssh` or `ssh-compose`. The
remotes are on the `config.yml` of the directory, also with a chain of hops. The format
is that of [ssh-compose](https://github.com/MottainaiCI/ssh-compose), used as a library,
so who already has its remotes can share them:

```yaml
version: "1"
default-remote: relay
remotes:
  relay:
    host: relay.example.org
    port: 2222
    protocol: tcp
    auth_type: publickey
    user: edge-1
    privatekey_file: /etc/mottainai-pawaanpu/ssh/edge-1
    options:
      host_key: ssh-ed25519 AAAA...    # Public key of the relay.
```

A host that can't be verified is always refused:

| Option of the remote, of a hop | Use |
|---|---|
| `options.host_key`, `host_keys` | admit only these public keys |
| `host_ca_keys` | admit only the SSH certificates signed by these CAs |
| `known_hosts` | file with the keys, default `~/.ssh/known_hosts` and that of the system; `--known-hosts` replaces it |
| `host_key_check: accept-new` | store the key of an unknown host and refuse it if it changes. `insecure` isn't available: it's handled as `strict` |
| `proxy: socks5://[user:pass@]host[:port]` | reach the host through a SOCKS5 server, seen from the previous hop |

`host_key_check` and `known_hosts` are available also at the top level of the file.

The key of a runtime identifies it on the
relay and permits only its own tunnels: no shell, no other connections. The relay
is a dedicated SSH server and doesn't need sshd. Any connection is restored
independently; the sessions of the clients continue.

`pawaanpu-tunnel` forwards to the runtime only TLS streams, so a compromised relay
can't use the trust of the local unix sockets.

## Forward

To reach a runtime through a machine with SSH, also when it has only the unix
sockets:

    pawaanpu-tunnel forward vm1 --dir /run/user/1000/vm1 &
    pawaanpuctl -e unix:/run/user/1000/vm1 shell

The command creates the local sockets, accessible only by the user, and forwards
them. On the runtime the identity is that of the remote SSH user. For a runtime
with TLS use `--runtime tcp:127.0.0.1` and `-e unix-tls:<directory>`: the identity
is that of the certificate.

`pawaanpuctl shell` doesn't use SSH: the terminal is a stream of the events plane,
with the same identity, policies and audit of the other operations, and it's
available on vsock and where sshd doesn't exist. `pawaanpu-tunnel` is in a separate
module, with its `vendor`, because the ssh-compose library has many dependencies.

## pawaanpu-hostd

On the host of the virtual machines and of the containers (`configs/hostd.yml`). It
publishes the guests with a stable id and not with the CID, that could be
reassigned: a wrong guest doesn't have the certificate and it's refused by the
client.

The guests are static or found by the commands of `discovery`, a list of sources with
their own interval, labels and hooks; the examples for libvirt and Incus are on
`integrations/examples/discovery`. If a command fails its known guests remain and the
other sources aren't affected. An id is only of the first source that returns it. For a container share the directory of the sockets and
enable `transports.unix.tls_profile` on its runtime. The guests
of the configuration and of the discovery are never created or removed.

With `hooks` it can start, stop, reboot, pause and resume them, through scripts of the
administrator (`integrations/examples/hooks`). Since the public listeners don't
authenticate the clients, the actions have a separate listener, `manage`, that needs a
client certificate and a rule of `manage.access`:

| Request | Answer |
|---|---|
| `GET /v1/guests` | guests visible to the user, with the actions permitted |
| `POST /v1/guests/<id>/<action>` | at the end of the script (or of the shutdown): 200, 403, 404, 409 (another action in progress), 501 (hook not defined) or 502 (script failed) |
| `POST /v1/guests/<id>/drain` `{"reboot", "max_wait_seconds"}`, `undrain` | see [Drain](#drain) |

Every user has its own limits (`manage.limits`): requests in progress, requests that wait
(`wait_seconds`) and requests for second. Over them the answer is 429 `RESOURCE_EXHAUSTED`. The
body of a request must arrive within `body_timeout` (408) and be at most 64 KiB (413); the
operations that follow don't have a deadline.

`pawaanpuctl guest` is the client. The script is executed with the user of hostd, one at a
time for every guest, and continues also if the client disconnects; its output is only on
the log of hostd. A machine started directly by a script would be stopped together with the
service: use the service of the hypervisor.

### Machines on request

`flavors` contains the types of machines that the clients can create. `type` selects the
hypervisor: only `qemu` is available (package `pkg/vm`, used also by mottainai-agent), with
its options in the section `qemu`, also the custom arguments `args`.

| Request | Answer |
|---|---|
| `GET /v1/flavors` | flavors permitted to the user |
| `POST /v1/guests` `{"flavor", "ttl_seconds", "persistent"}` | 202, with the state `creating`; 429 over the limits |
| `GET /v1/guests/<id>?wait_seconds=<n>` | the guest, at the end of the creation; for the owner `access` contains how to connect |
| `POST /v1/guests/<id>/renew` `{"ttl_seconds"}` | new expiration, from now; 409 after the end of the CA |
| `PUT`, `DELETE /v1/guests/<id>/members/<user>` | another user can enter in the machine (also `members` of the creation), only for the owner |
| `DELETE /v1/guests/<id>` | at the end of the removal |

The Go client is `pkg/integration/host`. With `vms.enabled: false`, or without flavors, the
machines can't be created, renewed or removed (501): hostd has only the guests and the hooks.

* Every machine has its own disk and its own CA, that isn't saved. hostd signs a certificate
  for the key that the owner used on the request: the private key isn't sent and the other
  users can't enter in the machine.
* The owner is a name: more certificates with the same name are the same user. The members
  have their identity and a certificate valid `vms.member_validity` (default 1h). When a member is removed hostd signs a
  CRL with the CA of the machine, that contains also the name of the user, and sends it with
  `RuntimeService.UpdateRevocationList`: the daemon refuses those certificates and ends the sessions and the executions of the user. See
  [Revocation](#revocation) if the machine can't receive it.
* The certificate of a temporary machine ends 5 minutes after it. `renew` signs another one for
  the same key and sends it with `RuntimeService.UpdateCertificate`: the daemon accepts it only
  from the CA that issued the current one, with the same names. Without the confirmation of the
  machine the expiration doesn't change. The limits are `vms.max_ttl` for each request and
  `vms.ca_validity`, from the creation, for the whole life. A daemon that doesn't support it
  can't be renewed.
* A change (`share`, `unshare`, `renew`, `start`, `stop`, `reboot`) that can't be saved is
  refused with `INTERNAL`, without events: otherwise it would be lost at the next start.
* The machines are processes of hostd. The temporary ones are removed at the expiration, at
  the end of the system and with the stop of hostd. Their owner and expiration are in
  `<vms.state_dir>/<id>/machine.yml`: if hostd is killed, at its next start it terminates the
  processes that survived, removes the files and writes the event `vm.removed`.
* They aren't announced to a gateway, because their CA is different.
* `destroy` on the machines of the others needs an explicit rule: `"*"` doesn't include it.
* With systemd use `contrib/systemd/examples/hostd-vms.conf`.

* The output of the serial console is in `console.log` and `console.log.1`, in the directory of
  the machine: together at most `console_size` MiB (default 4), then the oldest is removed.

### Revocation

`DELETE /v1/guests/<id>/members/<user>` always removes the user, that doesn't receive other
certificates. `revocation` in the answer tells if the machine knows it:

| Status | `revocation` | Meaning |
|---|---|---|
| 200 | `revoked` | the machine confirmed, or it isn't running |
| 202 | `revocation_pending` | the machine didn't confirm, with the `reason` |

* With `revocation_pending` hostd closes the connections of the machine and tries again, after
  5 seconds and then up to every 30, until the machine confirms. The same request tries
  immediately. The event `vm.unshared` has the same `state`, and `vm.access_revoked` is the end.
* In the meantime a certificate saved by the user is valid until its end, at most
  `vms.member_validity`. With `vms.strict_revocation: true` hostd refuses instead all the
  connections to the machine, also of its owner (`access_blocked`), until the machine confirms or
  those certificates expire. In this mode the new connections are refused also during the first
  attempt. hostd controls only its own listeners: a machine reachable in another way, i.e. for
  the custom `args`, isn't blocked.
* The owner sees the users in `revocation_pending` of the guest, the administrator also on
  `/status`. They are in `machine.yml`, and remain after a restart of hostd.
* A machine stopped or restarted has another CA: the revocation is completed. A daemon that doesn't
  support `UpdateRevocationList` never confirms: it's completed at the end of the certificates.
* `pawaanpuctl guest unshare` waits for the confirmation, up to `--wait`, otherwise it fails.

### Persistent machines

A user in a rule with `persistent: [<flavor>]` (complete names, without wildcards) can create
machines without expiration, up to `vms.max_persistent` and `vms.max_persistent_per_user`.

* `<vms.state_dir>/persistent/<id>` contains `machine.yml`, with the options of the flavor at
  the creation, and the disk: a complete copy of the image, that can then change.
* With the stop of hostd they receive the ACPI power button (after `vms.stop_timeout` they are
  interrupted) and start again with it. Those stopped, by a user or from the inside, remain
  stopped. After a kill of hostd QEMU ends too, and the machine starts again as after a power
  failure.
* The CA and the certificates are renewed at every start, for a year.
* The states are `creating`, `starting`, `running`, `drain`, `drain-reboot`, `stopping`,
  `stopped` and `failed`.

### Drain

`drain` marks a guest, also of the discovery: the clients that respect it (mottainai-agent,
pawaanpu-mcp) don't use it for new work. It never closes a connection. With `reboot` the guest is
restarted after 5 seconds without connections, or in any case after `max_wait_seconds`
(default 1h), and it's available again. For the guests with hooks also the action `reboot` is
necessary, and the guest is available when it's healthy at least 10 seconds after the hook.
The drains survive a restart of hostd (`state_dir`).

hostd counts the connections and not the executions: those in background without a client
aren't seen. pawaanpu-mcp closes its unused connections after 10 minutes.

### Events

`GET /v1/events?after=<cursor>&wait_seconds=<n>` returns the events `vm.*` and `guest.*` with the
next cursor (`now` for only the new ones), and a `gap` if some of them were removed
(`events.max_size`). A user sees those of its machines; the action `events`, always explicit,
permits those of the others. [pawaanpu-events](events.md) forwards them.

`GET /status` on the local address `status` returns the state of guests or tunnels.
With `announce` the relay and hostd register the reachable runtimes on a
[gateway](gateway.md#registry).
