# /opt/fex/gunicorn.conf.py

# Gunicorn now listens on 8444 (plain HTTP) — nginx handles SSL on 8443



bind         = "127.0.0.1:8444"   # localhost only, nginx proxies in front

workers      = 4

worker_class = "uvicorn.workers.UvicornWorker"



timeout             = 30

keepalive           = 5

max_requests        = 1000

max_requests_jitter = 100



accesslog = "/var/log/fex/apihub-access.log"

errorlog  = "/var/log/fex/apihub-error.log"

loglevel  = "info"


# ── Prometheus metrics ────────────────────────────────────────────────────────
# The 4 workers each write counters to shared mmap files in PROMETHEUS_MULTIPROC_DIR;
# a single metrics server in the MASTER aggregates them and serves on its own port.
# This is what makes counters correct under both multi-worker and max_requests
# recycling (a per-worker in-memory counter would be neither).
import os

_MULTIPROC_DIR = os.environ.setdefault("PROMETHEUS_MULTIPROC_DIR", "/tmp/fex-metrics")
_METRICS_PORT = 9100   # container-internal; the host port is mapped in compose


def on_starting(server):
    # Clear stale mmap files from a previous boot, or their counters would be
    # read back and double-count on the next scrape.
    os.makedirs(_MULTIPROC_DIR, exist_ok=True)
    for f in os.listdir(_MULTIPROC_DIR):
        if f.endswith(".db"):
            os.remove(os.path.join(_MULTIPROC_DIR, f))


def when_ready(server):
    # Runs once in the master. Serves aggregated metrics on their own port,
    # independent of the app port (8444) and of worker lifetimes.
    from prometheus_client import CollectorRegistry, multiprocess, start_http_server
    registry = CollectorRegistry()
    multiprocess.MultiProcessCollector(registry)
    start_http_server(_METRICS_PORT, registry=registry)
    server.log.info("prometheus metrics on :%d", _METRICS_PORT)


def child_exit(server, worker):
    # Reap a recycled/dead worker's series so they don't linger.
    from prometheus_client import multiprocess
    multiprocess.mark_process_dead(worker.pid)
