#!/bin/sh
# Installs on Docker daemons that did not build the images, one per image store. The two stores
# give the same image different IDs, so installing only where the installer was built proves nothing.
# Usage: tests/stores.sh [INSTALLER]   Needs permission to run a privileged container.
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
INSTALLER=$(realpath "${1:-$(ls -v "$HERE"/../dist/quayhold-installer-* | tail -1)}")
WORK=$(mktemp -d /tmp/qh-st.XXXXXX)
NAME=qh-stores-$$
trap 'docker rm -fv "$NAME-classic" "$NAME-containerd" >/dev/null 2>&1; rm -rf "$WORK"' EXIT

for store in classic containerd; do
    feature=true
    [ "$store" = classic ] && feature=false
    mkdir "$WORK/$store"
    docker run -d --privileged --network none --name "$NAME-$store" -v "$WORK/$store:/run/qh" docker:29-dind \
        dockerd -H unix:///run/qh/d.sock -G "$(id -g)" --feature containerd-snapshotter=$feature >/dev/null
    socket="unix://$WORK/$store/d.sock"
    tries=0
    until DOCKER_HOST=$socket docker info >/dev/null 2>&1; do
        tries=$((tries + 1))
        [ $tries -lt 60 ] || { docker logs "$NAME-$store" | tail -20; exit 1; }
        sleep 1
    done
    echo "== $store image store"
    root="$WORK/$store/root"
    DOCKER_HOST=$socket "$INSTALLER" install --root "$root" --project QH-Stores --no-start --no-service --yes \
        --lan-ip 127.0.0.1 --http-port 28080 --https-port 28443 --ldaps-port 20636 --dot-port 20853 \
        --smb-port 20445 --dns-port 25353
    # Nothing is started, so repair has that to report; the images must not be part of it.
    report=$(DOCKER_HOST=$socket "$root/bin/qhctl" --root "$root" repair --check 2>&1 || true)
    echo "$report" | grep -q "all images are loaded" || { echo "$report"; exit 1; }
    grep -qx "COMPOSE_PROJECT_NAME=qh-stores" "$root/.env"
    DOCKER_HOST=$socket docker compose --project-directory "$root" -f "$root/docker-compose.yml" config -q
done
echo "Installs on both image stores."
