FROM python:3.11-slim

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY scripts/glean_cf_sync.py /app/glean_cf_sync.py

RUN useradd -m -u 10001 bridge && mkdir -p /data && chown bridge:bridge /data
USER 10001

ENV STATE_DB_PATH=/data/glean_changefeed_catalog.db
ENTRYPOINT ["python", "/app/glean_cf_sync.py"]
