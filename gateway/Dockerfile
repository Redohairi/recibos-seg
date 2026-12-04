FROM debian:bookworm-slim

RUN apt-get update \
 && apt-get install -y --no-install-recommends iptables ulogd2 iproute2 iputils-ping procps conntrack \
 && rm -rf /var/lib/apt/lists/*

ENTRYPOINT ["/bin/sh", "/fw/entrypoint.sh"]
