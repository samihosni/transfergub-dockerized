import os

import hmac

import secrets

from datetime import timedelta



from fastapi import APIRouter, Request, Response, Depends, HTTPException, Form

from fastapi.responses import JSONResponse



from app import db

from app import audit

from app.config import DATAMOVER_BASE, LUSTRE_BASE, BROKER_SECRET, MAX_UPLOAD_BYTES

from app.lister import nfs_write

from app.logging_conf import log

from app.utils import now_utc, safe_filename

from app.auth.session import require_role, verify_csrf



router = APIRouter()



# ---------------------------------------------------------------------------

# Upload - verify (NGINX auth_request for uploads)

# ---------------------------------------------------------------------------





@router.get("/internal/verify-upload")



async def verify_upload(request: Request):



    """Called by datamover nginx before allowing an upload."""



    upload_token = request.headers.get("X-Upload-Token", "")



    filename     = request.headers.get("X-Filename", "")







    if not upload_token:



        raise HTTPException(status_code=401, detail="Missing upload token")







    try:



        async with db.pg_pool.acquire(timeout=5.0) as conn:



            row = await conn.fetchrow(



                """



                SELECT user_id, upload_path, status, expires_at



                FROM upload_sessions



                WHERE upload_token=$1



                """,



                upload_token



            )



            if not row:



                raise HTTPException(status_code=401, detail="Invalid upload token")



            if row["status"] != "active":



                raise HTTPException(status_code=403, detail="Upload session expired or used")



            if now_utc() > row["expires_at"]:



                await conn.execute("UPDATE upload_sessions SET status='expired' WHERE upload_token=$1", upload_token)



                raise HTTPException(status_code=403, detail="Upload token expired")







            safe_name   = safe_filename(filename) if filename else "upload"



            upload_path = os.path.join(row["upload_path"], safe_name)







            await audit.record(
                "upload.verify", category=audit.TRANSFER,
                actor=row["user_id"], actor_roles=[], source="system",
                ip=audit.client_ip(request), target=upload_path,
                target_type="upload", detail={"path": upload_path}, conn=conn,
            )

            log.info("verify_upload_success", path=upload_path)

            return Response(



                content="OK",



                status_code=200,



                headers={



                    "X-Upload-Path":   upload_path,



                    "X-User-Id":       row["user_id"],



                    "X-Broker-Secret": BROKER_SECRET,



                }



            )



    except HTTPException:



        raise

    except Exception as e:



        log.error("verify_upload_error", error=str(e))



        raise





# ---------------------------------------------------------------------------



# Upload - init (called by frontend to get an upload token)



# ---------------------------------------------------------------------------





@router.post("/action/upload/init")



async def init_upload(



    request: Request,



    filename:   str = Form(...),



    csrf_token: str = Form(...),



    user: dict = Depends(require_role(["VCC_USER", "ZA_USER"])),



):



    if not verify_csrf(request, csrf_token):



        raise HTTPException(status_code=403, detail="CSRF check failed")







    safe_name = safe_filename(filename)



    if not safe_name:



        raise HTTPException(status_code=400, detail="Invalid filename")







    username   = user["user_id"].split("@")[0]



    upload_dir = os.path.join(LUSTRE_BASE, f"{username}_dir")







    upload_token = secrets.token_urlsafe(48)



    expires_at   = now_utc() + timedelta(hours=1)  # upload token valid for 1 hour







    async with db.pg_pool.acquire() as conn, conn.transaction():



        await conn.execute(



            """



            INSERT INTO upload_sessions (upload_token, user_id, upload_path, expires_at)



            VALUES ($1, $2, $3, $4)



            """,



            upload_token,



            user["user_id"],



            upload_dir,



            expires_at,



        )

        await audit.record(
            "upload.init", category=audit.TRANSFER, target=upload_dir,
            target_type="upload", detail={"file": safe_name},
            conn=conn, **audit.ctx(request, user),
        )



    upload_url = f"{DATAMOVER_BASE}/ul/{upload_token}"



    log.info("upload_init", user=user["user_id"], dir=upload_dir, file=safe_name)







    return JSONResponse({



        "upload_url":    upload_url,



        "upload_token":  upload_token,



        "filename":      safe_name,



        "expires_at":    expires_at.isoformat(),



    })


# ---------------------------------------------------------------------------
# Upload - receive (the /ul/ body, rerouted from the retired root-writing upload-server)
# ---------------------------------------------------------------------------
@router.api_route("/internal/upload-lustre", methods=["POST", "PUT"])
async def upload_lustre(request: Request):
    """Receive the /ul/ upload body and write it through the SETUID broker so it lands AS the user
    (kernel ACL enforces), replacing the old upload-server that wrote as root (Finding: bonus). Secret-
    gated; X-User-Id + X-Upload-Path are trusted from the datamover's auth_request (verify-upload),
    exactly like /internal/upload. The body is STREAMED to the broker — never buffered whole."""
    if not BROKER_SECRET or not hmac.compare_digest(request.headers.get("X-Broker-Secret", ""), BROKER_SECRET):
        raise HTTPException(status_code=403, detail="forbidden")
    uname = (request.headers.get("X-User-Id", "").split("@", 1)[0] or "").strip().lower()
    path  = request.headers.get("X-Upload-Path", "")
    if not uname or not path:
        raise HTTPException(status_code=400, detail="missing user or path")
    size = int(request.headers.get("content-length") or 0)
    if size <= 0:
        raise HTTPException(status_code=400, detail="empty body")
    if MAX_UPLOAD_BYTES and size > MAX_UPLOAD_BYTES:
        raise HTTPException(status_code=413, detail=f"Upload exceeds the {MAX_UPLOAD_BYTES}-byte limit")
    ok, err = await nfs_write(uname, path, request.stream(), size)
    if not ok:
        raise HTTPException(status_code=(403 if err == "permission denied" else 502),
                            detail=f"Upload failed: {err}")
    await audit.record("file.upload", category=audit.TRANSFER, actor=uname, actor_roles=[], source="ul",
                       ip=audit.client_ip(request), target=path, target_type="file", detail={"bytes": size})
    return JSONResponse({"status": "success", "bytes": size})
