#!/bin/sh
# Complete chain of a sign-in with OIDC, on a single computer and without root:
#
#   browser or CI job -> Dex (identity provider) -> token -> pawaanpu-gateway -> node
#
#   oidc-demo.sh up             create the certificates and start all
#   oidc-demo.sh login <name>   sign in with the browser, i.e. as alice or bob
#   oidc-demo.sh ci             sign in as a CI job, without a person
#   oidc-demo.sh build <name>   build a project on the node with that sign-in
#   oidc-demo.sh down           stop all; with --remove delete also the files
#
# Options, as variables:
#   DEMO_DIR   directory of configuration, logs and tokens (default ~/pawaanpu-oidc)
#   DEX        path of a dex binary, in place of the container
#   ENGINE     docker or podman (default the first available)
#
# It's only a demo: the passwords are public and Dex uses HTTP on the loopback.
set -eu
umask 077

dir=${DEMO_DIR:-$HOME/pawaanpu-oidc}
image=ghcr.io/dexidp/dex:v2.46.1
issuer=http://127.0.0.1:5556/dex
gateway=https://localhost:7443
api=$gateway/api/v1/runtimes/node1
# The audience is always the client "pawaanpu", for the persons and for the CI.
scope="openid profile groups audience:server:client_id:pawaanpu"

die() { echo "ERROR: $*" >&2; exit 1; }
say() { printf '%-10s %s\n' "$1" "$2"; }
need() { for c in "$@"; do command -v "$c" > /dev/null || die "$c not found"; done; }

# start <name> <command>...: the log is <name>.log, the process <name>.pid.
start() {
	name=$1; shift
	nohup "$@" > "$dir/$name.log" 2>&1 < /dev/null &
	echo $! > "$dir/$name.pid"
}

# wait_for <name> <command>...: until the command succeeds.
wait_for() {
	name=$1; shift
	i=0
	until "$@" > /dev/null 2>&1; do
		i=$((i + 1))
		[ $i -lt 30 ] || { tail -n 5 "$dir/$name.log" >&2 2> /dev/null; die "$name doesn't start: see $dir/$name.log"; }
		sleep 1
	done
}

engine() {
	for e in ${ENGINE:-docker podman}; do
		if command -v "$e" > /dev/null && "$e" info > /dev/null 2>&1; then echo "$e"; return; fi
	done
	die "docker or podman not available: define DEX with the path of a dex binary"
}

certificates() {
	pawaanpuctl pki -d "$dir/pki" ca
	pawaanpuctl pki -d "$dir/pki" server node node1
	pawaanpuctl pki -d "$dir/pki" server gateway localhost 127.0.0.1
	# This CA signs the certificates of the users: only the gateway has its key.
	pawaanpuctl pki -d "$dir/delegation" ca
}

# The identity provider: two persons, a program for their sign-in and a CI job.
dex_config() {
	cat > "$dir/dex.yml" <<-EOF
	issuer: $issuer
	storage: {type: memory}
	web: {http: 127.0.0.1:5556}
	logger: {level: info, format: json}
	expiry: {idTokens: 10m}
	oauth2:
	  skipApprovalScreen: true
	  grantTypes:
	    - urn:ietf:params:oauth:grant-type:device_code
	    - client_credentials
	enablePasswordDB: true
	staticPasswords:          # The password is: password
	  - {email: alice@example.org, username: alice, userID: alice-1, groups: [developers],
	     hash: "\$2a\$10\$2b2cU8CPhOTaGrs1HRQuAueS7JTT5ZHsHSzYiFPm1leZck7Mc8T4W"}
	  - {email: bob@example.org, username: bob, userID: bob-1, groups: [viewers],
	     hash: "\$2a\$10\$2b2cU8CPhOTaGrs1HRQuAueS7JTT5ZHsHSzYiFPm1leZck7Mc8T4W"}
	staticClients:
	  - id: pawaanpu            # The audience of the tokens.
	    name: Mottainai Pawaanpu
	    public: true
	    trustedPeers: [pawaanpu-cli, ci-build]
	  - id: pawaanpu-cli        # The persons, with the browser.
	    name: Pawaanpu command line
	    public: true
	    redirectURIs: [/dex/device/callback]
	  - id: ci-build            # The CI job, with a secret.
	    name: CI build
	    secretEnv: DEMO_CI_SECRET
	    clientCredentialsClaims: {groups: [ci]}
	EOF
	# Without secrets: the user of the container must be able to read it.
	chmod 644 "$dir/dex.yml"
}

node_config() {
	cat > "$dir/node.yml" <<-EOF
	agent:
	  name: node1
	  state_dir: $dir/node
	  runtime_dir: $dir/run
	policies:
	  build:
	    allow: [runtime.read, workspace.*, execution.*, archive.*, filesystem.*]
	tls_profiles:
	  default-mtls:
	    cert: $dir/pki/node.crt
	    key: $dir/pki/node.key
	    client_ca: $dir/pki/ca.crt
	    delegation_ca: $dir/delegation/ca.crt
	transports:
	  vsock: {enabled: false}
	  unix:
	    directory: $dir/run
	    access: {admins: ["$(id -u)"]}  # Who started the demo sees all.
	  tcp:
	    enabled: true
	    bind_address: 127.0.0.1
	    ports: {control: 17001, data: 17002, events: 17003}
	    access:
	      allowed: ["delegated:*"]     # Only the users of the gateway.
	      delegated_policy: build
	logging:
	  audit: $dir/audit.log
	EOF
}

gateway_config() {
	cat > "$dir/gateway.yml" <<-EOF
	address: 127.0.0.1:7443
	cert: $dir/pki/gateway.crt
	key: $dir/pki/gateway.key
	runtime_ca: $dir/pki/ca.crt
	delegation:
	  ca: $dir/delegation/ca.crt
	  key: $dir/delegation/ca.key
	authentication:
	  oidc:
	    - issuer: $issuer
	      audience: pawaanpu
	      username_claim: sub
	      groups_claim: groups
	runtimes:
	  - id: node1
	    endpoint:
	      transport: tcp
	      host: 127.0.0.1
	      ports: {control: 17001, data: 17002, events: 17003}
	access:
	  - groups: ["oidc:developers", "oidc:ci"]
	    runtimes: ["*"]
	    allow: ["*"]
	  - groups: ["oidc:viewers"]
	    runtimes: ["*"]
	    allow: ["runtime.read"]
	EOF
}

up() {
	need pawaanpuctl mottainai-pawaanpu pawaanpu-gateway curl jq openssl
	[ "$(id -u)" != 0 ] || die "execute it with a normal user: the commands of the node have the same user"
	[ ! -e "$dir" ] || die "$dir already exists: use '$0 down --remove'"
	[ -n "${DEX:-}" ] || engine=$(engine)
	mkdir -p "$dir"

	certificates
	say pki "certificates in $dir/pki, CA of the users in $dir/delegation"

	openssl rand -hex 32 | tr -d '\n' > "$dir/ci.secret"
	DEMO_CI_SECRET=$(cat "$dir/ci.secret"); export DEMO_CI_SECRET
	dex_config
	if [ -n "${DEX:-}" ]; then
		start dex "$DEX" serve "$dir/dex.yml"
	else
		echo "$engine" > "$dir/dex.engine"
		"$engine" run -d --name pawaanpu-oidc-dex --network host -e DEMO_CI_SECRET \
			-v "$dir/dex.yml:/etc/dex/demo.yml:ro" "$image" dex serve /etc/dex/demo.yml > /dev/null
	fi
	unset DEMO_CI_SECRET
	wait_for dex curl -sf "$issuer/.well-known/openid-configuration"
	say dex "identity provider on $issuer"

	node_config
	start node mottainai-pawaanpu daemon -c "$dir/node.yml"
	wait_for node pawaanpuctl -e "unix:$dir/run" health
	say node "node1 on 127.0.0.1:17001-17003, only for the users of the gateway"

	gateway_config
	start gateway pawaanpu-gateway -c "$dir/gateway.yml"
	wait_for gateway curl -s --cacert "$dir/pki/ca.crt" "$gateway/openapi.yaml"
	say gateway "REST API on $gateway"
}

# save <name> <answer of the provider>: the token is only on a file.
save() {
	token=$(printf %s "$2" | jq -r '.access_token // empty')
	[ -n "$token" ] || die "sign-in refused: $(printf %s "$2" | jq -r '.error_description // .error')"
	printf 'Authorization: Bearer %s' "$token" > "$dir/$1.header"
	echo "Token for $1 in $dir/$1.header:"
	printf %s "$token" | jq -R 'split(".")[1] | gsub("-"; "+") | gsub("_"; "/") | @base64d | fromjson
		| {iss, aud, sub, name, groups, expires: (.exp | todate)}'
}

# Device flow: the browser could be also on another device.
login() {
	need curl jq
	device=$(curl -s -d client_id=pawaanpu-cli --data-urlencode "scope=$scope" "$issuer/device/code")
	code=$(printf %s "$device" | jq -r '.device_code // empty')
	[ -n "$code" ] || die "answer of Dex not valid: $device"
	echo "Open this address and sign in as $1@example.org, password: password"
	printf %s "$device" | jq -r '"  \(.verification_uri_complete)", "Code: \(.user_code)"'
	interval=$(printf %s "$device" | jq -r '.interval // 5')
	while :; do
		sleep "$interval"
		answer=$(printf %s "$code" | curl -s -d client_id=pawaanpu-cli --data-urlencode device_code@- \
			-d grant_type=urn:ietf:params:oauth:grant-type:device_code "$issuer/token")
		case $(printf %s "$answer" | jq -r '.error // empty') in
		authorization_pending) ;;
		slow_down) interval=$((interval + 5)) ;;
		*) break ;;
		esac
	done
	save "$1" "$answer"
}

ci() {
	need curl jq
	save ci "$(curl -s -d grant_type=client_credentials -d client_id=ci-build \
		--data-urlencode "client_secret@$dir/ci.secret" --data-urlencode "scope=$scope" "$issuer/token")"
}

# call <curl option>...: a request to the gateway with the token of $user.
call() { curl -s --cacert "$dir/pki/ca.crt" -H "@$dir/$user.header" "$@"; }

# field <name> <answer>: a field of the answer, or its error.
field() {
	v=$(printf %s "$2" | jq -r ".$1 // empty")
	[ -n "$v" ] || die "$(printf %s "$2" | jq -r '"\(.error.code): \(.error.message)"')"
	echo "$v"
}

build() {
	need curl jq tar
	user=$1
	[ -f "$dir/$user.header" ] || die "sign in first: $0 login $user"
	json='Content-Type: application/json'

	answer=$(call -H "$json" -d "{\"name\": \"build-$user\"}" "$api/workspaces")
	ws=$(field id "$answer")
	say workspace "$ws, owner $(field owner "$answer")"

	mkdir -p "$dir/project"
	echo 'echo "Hello from $(uname -s)" | tee result.txt' > "$dir/project/build.sh"
	answer=$(call -H "$json" -d "{\"direction\": \"upload\", \"workspace_id\": \"$ws\"}" "$api/transfers")
	url=$(field content_url "$answer")
	answer=$(tar -C "$dir/project" -czf - . | call -T - -H 'Content-Encoding: gzip' "$gateway$url")
	say upload "$(field state "$answer")"

	answer=$(call -H "$json" -d "{\"workspace_id\": \"$ws\", \"command\": [\"sh\", \"build.sh\"]}" "$api/executions")
	run=$(field id "$answer")
	call -N -H 'Accept: text/plain' "$api/executions/$run/logs?follow=true" | sed 's/^/output     /'
	say exit "code $(call "$api/executions/$run/wait" | jq -r .exit_code)"
}

down() {
	for name in gateway node dex; do
		[ -f "$dir/$name.pid" ] || continue
		pid=$(cat "$dir/$name.pid")
		# After a reboot the pid could be of another process.
		if grep -qsF "$dir/$name.yml" "/proc/$pid/cmdline"; then kill "$pid"; fi
		rm "$dir/$name.pid"
		say $name stopped
	done
	if [ -f "$dir/dex.engine" ]; then
		"$(cat "$dir/dex.engine")" rm -f pawaanpu-oidc-dex > /dev/null
		rm "$dir/dex.engine"
		say dex stopped
	fi
	if [ "${1:-}" = --remove ] && [ -f "$dir/dex.yml" ]; then
		sleep 1
		rm -r "$dir"
		say files "$dir removed"
	fi
}

usage() { sed -n '2,/^set -eu/{/^set -eu/d;s/^# \{0,1\}//;p;}' "$0" >&2; exit 2; }

case ${1:-} in
up | ci) [ $# = 1 ] || usage; "$1" ;;
login | build)
	[ $# = 2 ] || usage
	case $2 in *[!a-z0-9-]* | '') die "name not valid" ;; esac
	"$1" "$2"
	;;
down) down "${2:-}" ;;
*) usage ;;
esac
