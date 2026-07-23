from fastapi import APIRouter, Request, Response, HTTPException



from app import db

from app import audit

from app.logging_conf import log

from app.utils import now_utc



router = APIRouter()



# ---------------------------------------------------------------------------

# Datamover Verification (NGINX auth_request for downloads)

# ---------------------------------------------------------------------------





@router.get("/internal/verify-link")



async def verify_link(request: Request, token: str):



    log.info("verify_link_request", client=request.client.host)



    if not token:



        raise HTTPException(status_code=401, detail="Missing token")







    try:



        async with db.pg_pool.acquire(timeout=5.0) as conn:



            row = await conn.fetchrow(



                "SELECT file_path, status, expires_at FROM links WHERE dm_token=$1",



                token



            )



            if not row:



                raise HTTPException(status_code=401, detail="Invalid token")



            if row["status"] != "active":



                raise HTTPException(status_code=403, detail="Token revoked or inactive")



            if now_utc() > row["expires_at"]:



                await conn.execute("UPDATE links SET status='expired' WHERE dm_token=$1", token)



                raise HTTPException(status_code=403, detail="Token expired")







            async with conn.transaction():
                await conn.execute("UPDATE links SET usage_count = usage_count + 1 WHERE dm_token=$1", token)
                await audit.record(
                    "link.download", category=audit.TRANSFER,
                    actor=None, actor_roles=[], source="system",
                    ip=audit.client_ip(request), target=row["file_path"],
                    target_type="link", detail={"path": row["file_path"]}, conn=conn,
                )

            log.info("verify_link_success", path=row["file_path"])

            return Response(



                content="OK",



                status_code=200,



                headers={"X-File-Path": row["file_path"]}



            )



    except HTTPException:



        raise

    except Exception as e:



        log.error("verify_link_error", error=str(e))



        raise
