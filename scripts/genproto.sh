#!/usr/bin/env bash
# Copyright © 2026 Mottainai
# See AUTHORS and LICENSE for the license details and contributors.
#
# Generate pkg/protocol from api/proto. It requires protoc; the plugins are
# installed under .tools with the versions defined here.

set -euo pipefail
cd "$(dirname "$0")/.."

export GOBIN="${PWD}/.tools"
[ -x "${GOBIN}/protoc-gen-go" ] || \
  go install google.golang.org/protobuf/cmd/protoc-gen-go@v1.36.12
[ -x "${GOBIN}/protoc-gen-go-grpc" ] || \
  go install google.golang.org/grpc/cmd/protoc-gen-go-grpc@v1.6.2

module=github.com/MottainaiCI/mottainai-pawaanpu
rm -rf pkg/protocol/v1
PATH="${GOBIN}:${PATH}" protoc -I api/proto \
  --go_out=. --go_opt=module="${module}" \
  --go-grpc_out=. --go-grpc_opt=module="${module}" \
  $(find api/proto/v1 -name '*.proto' | sort)
