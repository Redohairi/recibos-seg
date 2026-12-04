FROM python:3.12-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends curl nmap openssl iproute2 iputils-ping \
 && rm -rf /var/lib/apt/lists/* \
 && pip install --no-cache-dir requests==2.32.3
COPY entrypoint.sh /entrypoint.sh
ENTRYPOINT ["/bin/sh", "/entrypoint.sh"]
