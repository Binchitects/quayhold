#!/bin/sh
# Creates a test stack's two networks on small fixed subnets, for hosts whose Docker address
# pool is used up. Compose adopts them, and `uninstall` removes them with the stack.
# Usage: tests/networks.sh PROJECT THIRD_OCTET
set -e
docker network inspect "$1_front" >/dev/null 2>&1 || docker network create --subnet "10.231.$2.0/27" \
    --label com.docker.compose.project="$1" --label com.docker.compose.network=front "$1_front" >/dev/null
docker network inspect "$1_backend" >/dev/null 2>&1 || docker network create --internal --subnet "10.231.$2.32/27" \
    --label com.docker.compose.project="$1" --label com.docker.compose.network=backend "$1_backend" >/dev/null
