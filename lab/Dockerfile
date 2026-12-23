FROM debian:12-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e
RUN printf '#!/bin/sh\nexit 101\n' >/usr/sbin/policy-rc.d && chmod 755 /usr/sbin/policy-rc.d && \
    apt-get update -o Acquire::Retries=3 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    postgresql-15 pdns-server=4.7.3-2 pdns-backend-sqlite3 pdns-recursor=4.8.8-1+deb12u1 \
    kea-dhcp4-server=2.2.0-6 isc-dhcp-client=4.4.3-P1-2 iproute2 sqlite3 bind9-dnsutils \
    curl jq python3 socat && apt-get clean
ENV PATH="/usr/lib/postgresql/15/bin:${PATH}"
CMD ["sleep","infinity"]
