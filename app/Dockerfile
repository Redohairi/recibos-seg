FROM python:3.12-slim

RUN apt-get update \
 && apt-get install -y --no-install-recommends iproute2 sqlite3 \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /srv
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY recibos ./recibos
COPY tools ./tools
COPY entrypoint.sh /entrypoint.sh

EXPOSE 8000
ENTRYPOINT ["/bin/sh", "/entrypoint.sh"]
