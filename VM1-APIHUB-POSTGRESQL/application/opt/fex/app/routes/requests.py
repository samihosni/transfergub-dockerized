import secrets

from datetime import timedelta



from fastapi import APIRouter, Request, Depends, HTTPException, Form

from fastapi.responses import JSONResponse



from app import db

from app import audit

from app import metrics

from app.config import DATAMOVER_BASE

from app.logging_conf import log

from app.utils import now_utc, file_path_hash

from app.auth.session import require_role, require_session, verify_csrf



router = APIRouter()



# ---------------------------------------------------------------------------

# REQUESTS

# ---------------------------------------------------------------------------





@router.post("/action/request/new")



async def submit_request(



    request: Request,



    file_path:     str = Form(...),



    link_type:     str = Form(...),



    justification: str = Form(...),



    ttl_h:         int = Form(...),



    csrf_token:    str = Form(...),



    user: dict = Depends(require_role(["3P_USER"])),



):



    if not verify_csrf(request, csrf_token):



        raise HTTPException(status_code=403, detail="CSRF check failed")

    if link_type not in ("https", "webdav", "https-tar"):



        raise HTTPException(status_code=400, detail="Invalid link_type")



    if not (1 <= ttl_h <= 168):



        raise HTTPException(status_code=400, detail="TTL must be 1-168 hours")



    if len(justification) < 10:



        raise HTTPException(status_code=400, detail="Justification too short")







    async with db.pg_pool.acquire() as conn, conn.transaction():



        req_id = await conn.fetchval(



            """



            INSERT INTO requests



              (requester_id, requester_email, file_path, file_path_hash,



               link_type, justification, requested_ttl_h)



            VALUES ($1,$2,$3,$4,$5,$6,$7)



            RETURNING id



            """,



            user["user_id"], user["email"], file_path,



            file_path_hash(file_path), link_type, justification, ttl_h,



        )

        await audit.record(
            "request.create", category=audit.ADMIN, target=file_path,
            target_type="request", target_id=req_id,
            detail={"link_type": link_type, "ttl_h": ttl_h},
            conn=conn, **audit.ctx(request, user),
        )



    log.info("request_submitted", req_id=str(req_id), user=user["user_id"], file=file_path)

    return JSONResponse({"request_id": str(req_id), "status": "pending"})





@router.get("/api/requests")



async def list_requests(request: Request, user: dict = Depends(require_session)):



    roles = user.get("roles", [])







    async with db.pg_pool.acquire(timeout=5.0) as conn:



        if "VCC_USER" in roles:



            rows = await conn.fetch(



                """



                SELECT id, requester_id, requester_email, file_path, link_type,



                       justification, requested_ttl_h, status, created_at,



                       reviewed_by, reviewed_at, review_comment



                FROM requests ORDER BY created_at DESC LIMIT 200



                """



            )



        elif "3P_USER" in roles:



            rows = await conn.fetch(



                """



                SELECT r.id, r.file_path, r.link_type, r.justification, r.requested_ttl_h,



                       r.status, r.created_at, r.reviewed_at, r.review_comment,



                       l.dm_token, l.expires_at



                FROM requests r



                LEFT JOIN links l ON l.request_id = r.id



                WHERE r.requester_id=$1



                ORDER BY r.created_at DESC LIMIT 100



                """,



                user["user_id"],



            )



        else:



            raise HTTPException(status_code=403, detail="ZA users cannot view requests")







    reqs = [dict(r) for r in rows]



    for r in reqs:



        r["id"]          = str(r["id"])



        r["created_at"]  = r["created_at"].isoformat()  if r.get("created_at")  else None



        r["reviewed_at"] = r["reviewed_at"].isoformat() if r.get("reviewed_at") else None



        if "expires_at" in r:



            r["expires_at"] = r["expires_at"].isoformat() if r.get("expires_at") else None



    return JSONResponse({"requests": reqs})





@router.post("/action/request/approve")



async def approve_request(



    request: Request,



    request_id:     int = Form(...),



    review_comment: str = Form(default=""),



    csrf_token:     str = Form(...),



    user: dict = Depends(require_role(["VCC_USER"])),



):



    if not verify_csrf(request, csrf_token):



        raise HTTPException(status_code=403, detail="CSRF check failed")







    async with db.pg_pool.acquire(timeout=5.0) as conn, conn.transaction():



        row = await conn.fetchrow("SELECT * FROM requests WHERE id=$1", request_id)



        if not row:



            raise HTTPException(status_code=404, detail="Request not found")



        if row["status"] != "pending":



            raise HTTPException(status_code=409, detail="Request already reviewed")







        dm_token     = secrets.token_urlsafe(48)



        expires_at   = now_utc() + timedelta(hours=row["requested_ttl_h"])



        base_url     = DATAMOVER_BASE



        download_url = f"{base_url}/dl/{dm_token}"







        link_id = await conn.fetchval(



            """



            INSERT INTO links



              (link_type, created_by, created_by_role, file_path, file_path_hash,



               expires_at, dm_token, request_id)



            VALUES ($1,$2,'VCC_USER',$3,$4,$5,$6,$7)



            RETURNING id



            """,



            row["link_type"], user["user_id"], row["file_path"],



            file_path_hash(row["file_path"]), expires_at, dm_token, request_id,



        )







        await conn.execute(



            """



            UPDATE requests



            SET status='approved', reviewed_by=$1, reviewed_at=$2, review_comment=$3



            WHERE id=$4



            """,



            user["user_id"], now_utc(), review_comment, request_id,



        )

        await audit.record(
            "request.approve", category=audit.ADMIN, target=row["file_path"],
            target_type="request", target_id=request_id,
            detail={"link_id": link_id, "link_type": row["link_type"]},
            conn=conn, **audit.ctx(request, user),
        )
        await audit.record(
            "link.create", category=audit.ADMIN, target=row["file_path"],
            target_type="link", target_id=link_id,
            detail={"link_type": row["link_type"], "via": "request.approve",
                    "request_id": request_id},
            conn=conn, **audit.ctx(request, user),
        )

        metrics.request_review_latency_seconds.observe(
            (now_utc() - row["created_at"]).total_seconds())



    log.info("request_approved", request_id=request_id, reviewer=user["user_id"])

    return JSONResponse({



        "status":     "approved",



        "link_id":    str(link_id),



        "url":        download_url,



        "expires_at": expires_at.isoformat(),



    })





@router.post("/action/request/deny")



async def deny_request(



    request: Request,



    request_id:     int = Form(...),



    review_comment: str = Form(default=""),



    csrf_token:     str = Form(...),



    user: dict = Depends(require_role(["VCC_USER"])),



):



    if not verify_csrf(request, csrf_token):



        raise HTTPException(status_code=403, detail="CSRF check failed")







    async with db.pg_pool.acquire(timeout=5.0) as conn, conn.transaction():



        row = await conn.fetchrow("SELECT status, created_at FROM requests WHERE id=$1", request_id)



        if not row:



            raise HTTPException(status_code=404, detail="Request not found")



        if row["status"] != "pending":



            raise HTTPException(status_code=409, detail="Request already reviewed")







        await conn.execute(



            """



            UPDATE requests



            SET status='denied', reviewed_by=$1, reviewed_at=$2, review_comment=$3



            WHERE id=$4



            """,



            user["user_id"], now_utc(), review_comment, request_id,



        )

        await audit.record(
            "request.deny", category=audit.ADMIN, target=None,
            target_type="request", target_id=request_id,
            detail={"review_comment": review_comment}, conn=conn,
            **audit.ctx(request, user),
        )

        metrics.request_review_latency_seconds.observe(
            (now_utc() - row["created_at"]).total_seconds())



    log.info("request_denied", request_id=request_id, reviewer=user["user_id"])

    return JSONResponse({"status": "denied"})
