FROM zonectl-lab:bookworm
RUN test -x /usr/sbin/policy-rc.d && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends kea-ctrl-agent=2.2.0-6 && apt-get clean
