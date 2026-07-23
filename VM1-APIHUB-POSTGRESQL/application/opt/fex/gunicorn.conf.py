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
