# Lustre -> Mongo metadata indexer. Mirrors fex_sync.sh: run the seeder every 60s.
# MONGO_URL / LUSTRE_BASE / FEX_USERS are read from the environment (compose).
FROM python:3.12-slim

COPY docker/fex-sync/requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir -r /tmp/requirements.txt

COPY VM2-DATAMOVER/scripts/seed_metadata.py /opt/fex-sync/
WORKDIR /opt/fex-sync
ENV PYTHONUNBUFFERED=1

CMD ["sh", "-c", "while true; do python3 seed_metadata.py; sleep 60; done"]
