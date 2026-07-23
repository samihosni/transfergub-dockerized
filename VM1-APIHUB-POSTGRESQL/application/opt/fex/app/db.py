import asyncpg

from app.config import POSTGRES_DSN
from app.logging_conf import log

# ---------------------------------------------------------------------------
# DB connections
# ---------------------------------------------------------------------------

pg_pool: asyncpg.Pool = None


async def startup():
    global pg_pool
    pg_pool = await asyncpg.create_pool(POSTGRES_DSN, min_size=5, max_size=50, command_timeout=10)
    log.info("startup_complete", postgres="ok")


async def shutdown():
    await pg_pool.close()
