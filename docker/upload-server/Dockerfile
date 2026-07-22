# Upload receiver (FastAPI). Writes streamed uploads under /mnt/remote_tmp.
FROM python:3.12-slim

COPY docker/upload-server/requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir -r /tmp/requirements.txt

COPY VM2-DATAMOVER/application/upload_server.py /opt/fex-upload/
WORKDIR /opt/fex-upload
ENV PYTHONUNBUFFERED=1
EXPOSE 9000

# Bind 0.0.0.0 (the VM unit binds 127.0.0.1); the datamover-nginx proxies here.
CMD ["python", "-m", "uvicorn", "upload_server:app", "--host", "0.0.0.0", "--port", "9000"]
