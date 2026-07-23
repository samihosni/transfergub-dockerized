# TAR/archive streamer + WebDAV server (Python stdlib only — no requirements).
FROM python:3.12-slim

COPY VM2-DATAMOVER/application/archive_streamer.py /opt/archive-streamer/
WORKDIR /opt/archive-streamer
# ARCHIVE_BIND_HOST makes it listen for the datamover-nginx (the script defaults
# to 127.0.0.1 to preserve the VM behaviour).
ENV PYTHONUNBUFFERED=1 ARCHIVE_BIND_HOST=0.0.0.0
EXPOSE 9001

CMD ["python", "archive_streamer.py"]
