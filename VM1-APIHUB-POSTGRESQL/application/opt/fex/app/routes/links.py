import json

import secrets

from datetime import timedelta



from fastapi import APIRouter, Request, Depends, HTTPException, Form

from fastapi.responses import JSONResponse



from app import db

from app import audit

from app.config import DATAMOVER_BASE

from app.logging_conf import log

from app.utils import now_utc, file_path_hash

from app.auth.session import require_role, verify_csrf



router = APIRouter()



# ---------------------------------------------------------------------------

# LINKS

# ---------------------------------------------------------------------------





@router.post("/action/link/new")

async def create_link(



    request: Request,



    file_path:  str = Form(...),



    link_type:  str = Form(...),



    ttl_h:      int = Form(...),



    csrf_token: str = Form(...),



    user: dict = Depends(require_role(["VCC_USER", "ZA_USER"])),



):



    if not verify_csrf(request, csrf_token):



        raise HTTPException(status_code=403, detail="CSRF check failed")

    if link_type not in ("https", "webdav", "https-zip", "https-tar"):



        raise HTTPException(status_code=400, detail="Invalid link_type")



    if not (1 <= ttl_h <= 168):



        raise HTTPException(status_code=400, detail="TTL must be 1-168 hours")







    base_url     = DATAMOVER_BASE



    dm_token     = secrets.token_urlsafe(48)



    expires_at   = now_utc() + timedelta(hours=ttl_h)



    role         = "VCC_USER" if "VCC_USER" in user["roles"] else "ZA_USER"







    if link_type == "webdav":



        stored_path  = file_path



        download_url = f"{base_url}/dav/{dm_token}"



    elif link_type == "https-tar":



        stored_path  = file_path



        download_url = f"{base_url}/dl-archive/{dm_token}?fmt=tar"



    elif link_type == "https-zip":



        stored_path  = file_path



        download_url = f"{base_url}/dl-archive/{dm_token}?fmt=zip"



    else:



        stored_path  = file_path



        download_url = f"{base_url}/dl/{dm_token}"







    async with db.pg_pool.acquire() as conn, conn.transaction():

        link_id = await conn.fetchval(
            """
            INSERT INTO links
              (link_type, created_by, created_by_role, file_path, file_path_hash,
               expires_at, dm_token)
            VALUES ($1,$2,$3,$4,$5,$6,$7)
            RETURNING id
            """,
            link_type, user["user_id"], role,
            stored_path, file_path_hash(stored_path),
            expires_at, dm_token,
        )

        await audit.record(
            "link.create", category=audit.ADMIN, target=file_path,
            target_type="link", target_id=link_id,
            detail={"link_type": link_type, "ttl_h": ttl_h},
            conn=conn, **audit.ctx(request, user),
        )







    log.info("link_created", link_id=str(link_id), user=user["user_id"], file=file_path)

    return {



        "status":     "success",



        "link":       download_url,



        "link_id":    str(link_id),



        "link_type":  link_type,



        "expires_at": expires_at.isoformat(),



    }





@router.post("/action/link/batch")

async def create_batch_link(

    request: Request,

    file_paths: list[str] = Form(...),

    link_type:  str = Form(...),

    ttl_h:      int = Form(...),

    csrf_token: str = Form(...),

    user: dict = Depends(require_role(["VCC_USER", "ZA_USER"])),

):

    if not verify_csrf(request, csrf_token):

        raise HTTPException(status_code=403, detail="CSRF check failed")

    if link_type not in ("https-zip", "https-tar"):

        raise HTTPException(status_code=400, detail="Batch links must be https-zip or https-tar")

    if not (1 <= ttl_h <= 168):

        raise HTTPException(status_code=400, detail="TTL must be 1-168 hours")



    # de-dupe / sanity-check the selection

    file_paths = list(dict.fromkeys(p for p in file_paths if p))

    if len(file_paths) < 2:

        raise HTTPException(status_code=400, detail="Select at least 2 items for a batch link")

    if len(file_paths) > 100:

        raise HTTPException(status_code=400, detail="Too many items selected (max 100)")



    base_url     = DATAMOVER_BASE

    dm_token     = secrets.token_urlsafe(48)

    expires_at   = now_utc() + timedelta(hours=ttl_h)

    role         = "VCC_USER" if "VCC_USER" in user["roles"] else "ZA_USER"



    # Reuse the file_path TEXT column: prefix + JSON list, so a single link

    # row can represent many source paths without touching the schema.

    stored_path  = "BATCH:" + json.dumps(file_paths)

    fmt          = "zip" if link_type == "https-zip" else "tar"

    download_url = f"{base_url}/dl-archive/{dm_token}?fmt={fmt}"



    async with db.pg_pool.acquire() as conn, conn.transaction():

        link_id = await conn.fetchval(
            """
            INSERT INTO links
              (link_type, created_by, created_by_role, file_path, file_path_hash,
               expires_at, dm_token)
            VALUES ($1,$2,$3,$4,$5,$6,$7)
            RETURNING id
            """,
            link_type, user["user_id"], role,
            stored_path, file_path_hash(stored_path),
            expires_at, dm_token,
        )

        await audit.record(
            "link.create", category=audit.ADMIN, target_type="link", target_id=link_id,
            detail={"link_type": link_type, "count": len(file_paths), "ttl_h": ttl_h, "batch": True},
            conn=conn, **audit.ctx(request, user),
        )



    log.info("batch_link_created", link_id=str(link_id), user=user["user_id"], count=len(file_paths))

    return {

        "status":     "success",

        "link":       download_url,

        "link_id":    str(link_id),

        "link_type":  link_type,

        "expires_at": expires_at.isoformat(),

    }





# ---------------------------------------------------------------------------



# LINKS - update TTL (VCC/ZA only, must own the link)



# ---------------------------------------------------------------------------





@router.post("/action/link/ttl")



async def update_link_ttl(



    request: Request,



    link_id:    int = Form(...),



    ttl_h:      int = Form(...),



    csrf_token: str = Form(...),



    user: dict = Depends(require_role(["VCC_USER", "ZA_USER"])),



):



    if not verify_csrf(request, csrf_token):



        raise HTTPException(status_code=403, detail="CSRF check failed")

    if not (1 <= ttl_h <= 720):



        raise HTTPException(status_code=400, detail="TTL must be 1-720 hours")







    async with db.pg_pool.acquire() as conn, conn.transaction():



        row = await conn.fetchrow(



            "SELECT created_by, status FROM links WHERE id=$1", link_id



        )



        if not row:



            raise HTTPException(status_code=404, detail="Link not found")



        if row["created_by"] != user["user_id"]:



            raise HTTPException(status_code=403, detail="Not your link")



        if row["status"] != "active":



            raise HTTPException(status_code=409, detail="Link is not active")







        new_expires = now_utc() + timedelta(hours=ttl_h)



        await conn.execute(



            "UPDATE links SET expires_at=$1 WHERE id=$2",



            new_expires, link_id



        )

        await audit.record(
            "link.ttl", category=audit.ADMIN, target_type="link", target_id=link_id,
            detail={"new_ttl_h": ttl_h}, conn=conn, **audit.ctx(request, user),
        )



    log.info("link_ttl_updated", link_id=link_id, user=user["user_id"], new_ttl_h=ttl_h)

    return JSONResponse({"status": "updated", "expires_at": new_expires.isoformat()})





@router.post("/action/link/revoke")



async def revoke_link(



    request: Request,



    link_id:    int = Form(...),



    csrf_token: str = Form(...),



    user: dict = Depends(require_role(["VCC_USER", "ZA_USER"])),



):



    if not verify_csrf(request, csrf_token):



        raise HTTPException(status_code=403, detail="CSRF check failed")







    async with db.pg_pool.acquire() as conn, conn.transaction():



        row = await conn.fetchrow(



            "SELECT dm_token, created_by, status FROM links WHERE id=$1", link_id,



        )



        if not row:



            raise HTTPException(status_code=404, detail="Link not found")



        if row["created_by"] != user["user_id"]:



            raise HTTPException(status_code=403, detail="Not your link")



        if row["status"] != "active":



            raise HTTPException(status_code=409, detail="Link already revoked or expired")







        await conn.execute(



            "UPDATE links SET status='revoked', revoked_at=$1, revoked_by=$2 WHERE id=$3",



            now_utc(), user["user_id"], link_id,



        )

        await audit.record(
            "link.revoke", category=audit.ADMIN, target_type="link", target_id=link_id,
            conn=conn, **audit.ctx(request, user),
        )



    log.info("link_revoked", link_id=link_id, user=user["user_id"])

    return JSONResponse({"status": "revoked"})





@router.get("/api/links")



async def list_links(



    request: Request,



    user: dict = Depends(require_role(["VCC_USER", "ZA_USER"])),



):



    async with db.pg_pool.acquire() as conn:



        rows = await conn.fetch(



            """



            SELECT id, link_type, file_path, created_at, expires_at, status,



                   usage_count, revoked_at, dm_token



            FROM links



            WHERE created_by=$1



            ORDER BY created_at DESC



            LIMIT 100



            """,



            user["user_id"],



        )



    links = [dict(r) for r in rows]



    for lnk in links:



        lnk["id"]         = str(lnk["id"])



        lnk["created_at"] = lnk["created_at"].isoformat() if lnk["created_at"] else None



        lnk["expires_at"] = lnk["expires_at"].isoformat() if lnk["expires_at"] else None



        lnk["revoked_at"] = lnk["revoked_at"].isoformat() if lnk["revoked_at"] else None



        # Build the absolute download URL server-side, using the same

        # DATAMOVER_BASE the link was originally created with -- so the

        # frontend never has to guess/reconstruct it from its own origin

        # (which is wrong: the dashboard's origin is the frontend nginx,

        # not the datamover).

        if lnk["status"] == "active" and lnk["dm_token"]:

            if lnk["link_type"] == "webdav":

                lnk["download_url"] = f"{DATAMOVER_BASE}/dav/{lnk['dm_token']}/"

            elif lnk["link_type"] in ("https-tar", "https-zip"):

                fmt = "zip" if lnk["link_type"] == "https-zip" else "tar"

                lnk["download_url"] = f"{DATAMOVER_BASE}/dl-archive/{lnk['dm_token']}?fmt={fmt}"

            else:

                lnk["download_url"] = f"{DATAMOVER_BASE}/dl/{lnk['dm_token']}"

        else:

            lnk["download_url"] = None



    return JSONResponse({"links": links})
