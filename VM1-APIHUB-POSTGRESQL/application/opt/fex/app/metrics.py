"""
app/metrics.py — Prometheus metrics for the FEX apihub.

Most event metrics are DERIVED from the audit trail: audit.record() increments
`fex_audit_events_total` for every audited event (successes and denials alike),
so there is a single instrumentation point. The HTTP throughput/latency and the
3P review latency are classical (a middleware / an inline observe) because they
are not discrete audit events.

Served on a side port (9100) by the gunicorn master in multiprocess mode — see
gunicorn.conf.py. Labels are deliberately bounded and PII-free (never actor / ip
/ target / id), so series cardinality stays flat.
"""
from prometheus_client import Counter, Histogram

# ── Derived from the audit trail (audit.record() -> one .inc() per event) ──────
audit_events_total = Counter(
    "fex_audit_events_total",
    "Audited events, by type / category / outcome / source",
    ["event_type", "category", "outcome", "source"],
)

# ── Classical HTTP layer (metrics_middleware in main.py) ──────────────────────
http_requests_total = Counter(
    "fex_http_requests_total", "HTTP requests handled",
    ["route", "method", "status"],
)
http_request_duration_seconds = Histogram(
    "fex_http_request_duration_seconds", "HTTP request latency (seconds)",
    ["route", "method"],
    buckets=(0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30),
)

# ── 3P request -> review latency (observed inline in routes/requests.py) ──────
request_review_latency_seconds = Histogram(
    "fex_request_review_latency_seconds",
    "Seconds from a 3P request to its approval/denial",
    buckets=(5, 30, 60, 300, 900, 3600, 6 * 3600, 24 * 3600, 3 * 24 * 3600, 7 * 24 * 3600),
)


def http_route(request) -> str:
    """The matched route TEMPLATE, never the raw path. Raw paths are attacker-
    controlled (a 404 would mint a new label), so an unmatched request buckets
    under one fixed value."""
    route = request.scope.get("route")
    path = getattr(route, "path", None)
    return path if path else "<unmatched>"
