FROM python:3.11-slim

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY scripts/elastic_cf_sync.py /app/elastic_cf_sync.py

RUN useradd -m -u 10001 connector && mkdir -p /data && chown connector:connector /data
USER 10001

ENV STATE_DB_PATH=/data/changefeed_catalog.db
ENTRYPOINT ["python", "/app/elastic_cf_sync.py"]
