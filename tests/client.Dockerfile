# Test client: SMB, LDAP and DNS tools. Build once: docker build -t qh-e2e-client -f client.Dockerfile .
FROM debian:trixie-slim
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends smbclient ldap-utils bind9-dnsutils curl python3 && rm -rf /var/lib/apt/lists/*
