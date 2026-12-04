FROM debian:bookworm-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends tcpdump iproute2 procps \
 && rm -rf /var/lib/apt/lists/*
# Ocioso: as capturas são iniciadas pelos scripts (scripts/lib.sh)
CMD ["sleep", "infinity"]
