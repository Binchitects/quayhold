#!/bin/sh
# Installs the built installer into a throwaway stack on high ports and runs the end-to-end tests.
# Usage: tests/run.sh [basics|features|limits|share|protect|twofactor|apps|search|requests|antivirus|zones|domain|groups ...]   KEEP=1 leaves the last stack running.
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
INSTALLER=${INSTALLER:-$(ls -v "$HERE"/../dist/quayhold-installer-* | grep -v '\.sha256$' | tail -1)}
STACK=${STACK:-/tmp/qh-e2e}
INSTALLER=$(realpath "$INSTALLER")
export INSTALLER
docker image inspect qh-e2e-client >/dev/null 2>&1 || docker build -t qh-e2e-client -f "$HERE/client.Dockerfile" "$HERE"
remove() {
    # Mirrored backups are written by the server as root.
    [ -d "$STACK/backup" ] && docker run --rm -v "$STACK:/s" debian:trixie-slim rm -rf /s/backup >/dev/null 2>&1
    [ -x "$STACK/bin/qhctl" ] && "$STACK/bin/qhctl" --root "$STACK" uninstall --purge --yes >/dev/null 2>&1
    # Test clients and the server's backup folder leave files owned by root.
    [ -d "$STACK" ] && docker run --rm -v "$(dirname "$STACK"):/t" debian:trixie-slim rm -rf "/t/$(basename "$STACK")" >/dev/null 2>&1 || true
}
status=0
for suite in ${@:-basics features limits share protect twofactor apps search requests antivirus zones domain groups}; do
    remove
    sh "$HERE/networks.sh" qh-e2e 201
    "$INSTALLER" install --prefix "$STACK" --project qh-e2e --no-service --yes --lan-ip 127.0.0.1 --bind-ip 127.0.0.1 \
        --http-port "${E2E_HTTP_PORT:-18080}" --https-port 18443 --ldaps-port 10636 --dot-port 10853 --smb-port 10445 --dns-port 15353 >/dev/null
    echo "== $suite"
    STACK="$STACK" python3 -B "$HERE/$suite.py" || status=1
done
[ -n "$KEEP" ] || remove
exit $status
