# Dev-only StarFish REST mock (see starfish_mock.py). Resolves username->uid via the sssd
# sidecar (shared NSS socket), reads the seeded Lustre mount read-only, returns the query
# shape app/catalog.py expects. Pure stdlib — no requirements.
FROM python:3.12-slim
RUN apt-get update && apt-get install -y --no-install-recommends libnss-sss \
 && rm -rf /var/lib/apt/lists/* \
 && printf 'passwd:         files sss\ngroup:          files sss\nshadow:         files sss\nhosts:          files dns\n' > /etc/nsswitch.conf
COPY docker/starfish-mock/starfish_mock.py /opt/starfish-mock/
WORKDIR /opt/starfish-mock
ENV PYTHONUNBUFFERED=1
EXPOSE 8080
CMD ["python", "starfish_mock.py"]
