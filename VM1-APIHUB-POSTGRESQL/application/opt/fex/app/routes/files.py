from fastapi import APIRouter, Request, Depends
from fastapi.responses import JSONResponse

from app.auth.session import require_session

router = APIRouter()

# ---------------------------------------------------------------------------
# FILES
# ---------------------------------------------------------------------------
# File browsing is provided by StarFish (separate, later PR). The Mongo-backed
# catalog was removed (SSPL copyleft licence). Until StarFish is wired, this
# returns an empty listing so the portal still loads. Downloads and share-links
# work off known paths and do not depend on this endpoint.


@router.get("/api/files")
async def list_files(request: Request, user: dict = Depends(require_session)):
    roles = user.get("roles", [])
    is_3p = "3P_USER" in roles
    return JSONResponse({
        "user":                 user["user_id"],
        "roles":                roles,
        "files":                [],
        "catalog":              "unavailable",   # StarFish integration pending
        "can_generate_links":   not is_3p,
        "can_approve_requests": "VCC_USER" in roles,
        "can_upload":           "VCC_USER" in roles or "ZA_USER" in roles,
    })
