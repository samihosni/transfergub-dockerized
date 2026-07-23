# The apihub (FastAPI/gunicorn). No native build deps needed: the app talks to
# Postgres via asyncpg + psycopg2-binary and to Mongo via motor, and does NO
# direct AD/LDAP (identity/roles come from the OIDC token), so python-ldap and
# its libldap/gcc build layer are gone.
FROM python:3.12-slim

COPY docker/apihub/requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir -r /tmp/requirements.txt

# App source lives in the VM tree; one copy of every source file.
COPY VM1-APIHUB-POSTGRESQL/application/opt/fex /opt/fex
RUN mkdir -p /var/log/fex

WORKDIR /opt/fex
ENV PYTHONPATH=/opt/fex PYTHONUNBUFFERED=1
EXPOSE 8444

# gunicorn.conf.py binds 127.0.0.1:8444 and logs to files; override both so the
# app listens for other containers and logs to stdout/stderr.
CMD ["gunicorn", "app.main:app", "-c", "gunicorn.conf.py", \
     "-b", "0.0.0.0:8444", "--access-logfile", "-", "--error-logfile", "-"]
