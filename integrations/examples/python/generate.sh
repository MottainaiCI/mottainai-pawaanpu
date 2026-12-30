#!/bin/sh
# Generate the Python bindings on ./gen (it requires: pip install grpcio-tools).
set -e
cd "$(dirname "$0")"
api=../../../api/proto
mkdir -p gen
# shellcheck disable=SC2046
python3 -m grpc_tools.protoc -I "$api" --python_out=gen --grpc_python_out=gen $(cd "$api" && find . -name '*.proto' | sed 's|^\./||')
