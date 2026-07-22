import asyncpg

import motor.motor_asyncio



from app.config import POSTGRES_DSN, MONGO_URL, MONGO_DB

from app.logging_conf import log



# ---------------------------------------------------------------------------

# DB connections

# ---------------------------------------------------------------------------



pg_pool: asyncpg.Pool = None



mongo_client: motor.motor_asyncio.AsyncIOMotorClient = None



mongo_db = None





async def startup():



    global pg_pool, mongo_client, mongo_db



    pg_pool = await asyncpg.create_pool(POSTGRES_DSN, min_size=5, max_size=50, command_timeout=10)



    mongo_client = motor.motor_asyncio.AsyncIOMotorClient(MONGO_URL, serverSelectionTimeoutMS=5000)



    mongo_db = mongo_client[MONGO_DB]



    log.info("startup_complete", postgres="ok", mongo="ok")





async def shutdown():



    await pg_pool.close()



    mongo_client.close()
