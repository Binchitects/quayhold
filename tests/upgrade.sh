#!/bin/sh
# Installs an older release, puts data in it, upgrades with the new installer and checks nothing was lost.
# Usage: tests/upgrade.sh OLD_INSTALLER [NEW_INSTALLER]   KEEP=1 leaves the upgraded stack running.
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
OLD=$1
NEW=${2:-$(ls -v "$HERE"/../dist/quayhold-installer-* | grep -v '\.sha256$' | tail -1)}
STACK=${STACK:-/tmp/qh-up}
sh "$HERE/networks.sh" qh-up 202
"$OLD" install --prefix "$STACK" --project qh-up --no-service --yes --lan-ip 127.0.0.1 --bind-ip 127.0.0.1 \
    --http-port 28080 --https-port 28443 --ldaps-port 20636 --dot-port 20853 --smb-port 20445 --dns-port 25353 >/dev/null
STACK="$STACK" python3 -B "$HERE/upgrade.py" seed
"$NEW" upgrade --prefix "$STACK" --yes
STACK="$STACK" python3 -B "$HERE/upgrade.py" verify
[ -n "$KEEP" ] || { "$STACK/bin/qhctl" --root "$STACK" uninstall --purge --yes >/dev/null; docker run --rm -v "$(dirname "$STACK"):/t" debian:trixie-slim rm -rf "/t/$(basename "$STACK")"; }
