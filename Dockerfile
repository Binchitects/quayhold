# The build needs only these base images; no external Dockerfile frontend.
FROM node:22-alpine AS frontend
WORKDIR /ui
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY frontend ./
RUN npm run build

FROM rust:1.100.0-slim-trixie AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock* ./
COPY crates crates
RUN cargo build --release -p qh-api -p qh-ui -p qh-dns -p qh-init -p qh-quota \
 && RUSTFLAGS="-C target-feature=+crt-static" cargo build --release -p qh-ctl --target x86_64-unknown-linux-gnu

FROM scratch AS qhctl
COPY --from=build /src/target/x86_64-unknown-linux-gnu/release/qhctl /qhctl

FROM debian:trixie-slim AS api
RUN apt-get update && apt-get install -y --no-install-recommends acl poppler-utils && rm -rf /var/lib/apt/lists/*
COPY --from=build /src/target/release/qh-api /usr/local/bin/qh-api
COPY LICENSE THIRD-PARTY.md /usr/share/doc/quayhold/
LABEL org.opencontainers.image.source="https://github.com/Binchitects/quayhold" \
      org.opencontainers.image.licenses="MIT AND GPL-2.0-or-later AND (GPL-2.0-only OR GPL-3.0-only)" \
      org.opencontainers.image.description="Quayhold API"
ENTRYPOINT ["qh-api"]

# The web app: static files only, no data and no secrets.
FROM debian:trixie-slim AS web
COPY --from=build /src/target/release/qh-ui /usr/local/bin/qh-ui
COPY --from=frontend /ui/dist /srv
COPY LICENSE THIRD-PARTY.md /usr/share/doc/quayhold/
COPY --from=frontend /ui/node_modules/@fontsource-variable/inter/LICENSE /usr/share/doc/quayhold/fonts/inter.txt
COPY --from=frontend /ui/node_modules/@fontsource-variable/fraunces/LICENSE /usr/share/doc/quayhold/fonts/fraunces.txt
LABEL org.opencontainers.image.source="https://github.com/Binchitects/quayhold" \
      org.opencontainers.image.licenses="MIT AND OFL-1.1 AND ISC" \
      org.opencontainers.image.description="Quayhold web app"
USER 65534:65534
ENTRYPOINT ["qh-ui"]

FROM debian:trixie-slim AS dns
COPY --from=build /src/target/release/qh-dns /usr/local/bin/qh-dns
COPY LICENSE THIRD-PARTY.md /usr/share/doc/quayhold/
LABEL org.opencontainers.image.source="https://github.com/Binchitects/quayhold" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.description="Quayhold DNS server"
ENTRYPOINT ["qh-dns"]

FROM debian:trixie-slim AS samba-pkgs
# Slim images drop /usr/share/doc, which is where Samba ships its LDAP schema.
RUN rm -f /etc/dpkg/dpkg.cfg.d/docker \
 && apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends samba samba-common-bin libnss-ldapd nslcd acl \
 && rm -rf /var/lib/apt/lists/*

FROM samba-pkgs AS samba
COPY --from=build /src/target/release/libqh_quota.so /usr/local/lib/libqh_quota.so
# smbd reads the drive size correctly from a script, not from the binary run directly.
RUN printf '#!/bin/sh\nexec /usr/local/bin/qh-init dfree "$@"\n' > /usr/local/bin/qh-dfree && chmod 755 /usr/local/bin/qh-dfree \
 && printf '#!/bin/sh\nexec /usr/local/bin/qh-init infected\n' > /usr/local/bin/qh-infected && chmod 755 /usr/local/bin/qh-infected
COPY --from=build /src/target/release/qh-init /usr/local/bin/qh-init
COPY LICENSE THIRD-PARTY.md /usr/share/doc/quayhold/
LABEL org.opencontainers.image.source="https://github.com/Binchitects/quayhold" \
      org.opencontainers.image.licenses="MIT AND GPL-3.0-or-later" \
      org.opencontainers.image.description="Quayhold file server (Samba)"
ENTRYPOINT ["qh-init", "samba"]

# The virus scanner. ClamAV's signature files placed in signatures/ before the build are shipped with
# it; without them it waits for `qhctl antivirus import`.
FROM debian:trixie-slim AS scanner
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends clamav clamav-daemon \
 && rm -rf /var/lib/apt/lists/* /var/lib/clamav/*
COPY signatures /usr/share/qh-signatures
COPY --from=build /src/target/release/qh-init /usr/local/bin/qh-init
COPY LICENSE THIRD-PARTY.md /usr/share/doc/quayhold/
LABEL org.opencontainers.image.source="https://github.com/Binchitects/quayhold" \
      org.opencontainers.image.licenses="MIT AND GPL-2.0-only" \
      org.opencontainers.image.description="Quayhold virus scanner (ClamAV)"
ENTRYPOINT ["qh-init", "scanner"]

FROM debian:trixie-slim AS ldap
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends slapd \
 && rm -rf /var/lib/apt/lists/* /var/lib/ldap/*
COPY --from=samba-pkgs /usr/share/doc/samba/examples/LDAP/samba.schema /etc/ldap/qh/samba.schema
COPY --from=build /src/target/release/qh-init /usr/local/bin/qh-init
COPY LICENSE THIRD-PARTY.md /usr/share/doc/quayhold/
LABEL org.opencontainers.image.source="https://github.com/Binchitects/quayhold" \
      org.opencontainers.image.licenses="MIT AND OLDAP-2.8 AND GPL-3.0-or-later" \
      org.opencontainers.image.description="Quayhold directory (OpenLDAP)"
ENTRYPOINT ["qh-init", "ldap"]
