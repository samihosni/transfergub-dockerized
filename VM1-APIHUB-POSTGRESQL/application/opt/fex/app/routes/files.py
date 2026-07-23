from fastapi import APIRouter, Request, Depends

from fastapi.responses import JSONResponse



from app import db

from app.auth.session import require_session



router = APIRouter()



# ---------------------------------------------------------------------------

# FILES

# ---------------------------------------------------------------------------





@router.get("/api/files")



async def list_files(request: Request, user: dict = Depends(require_session)):



    user_id = user["user_id"]



    roles   = user.get("roles", [])







    try:



        collection = db.mongo_db["files"]



        cursor = collection.find({"$or": [{"owner": user_id}, {"user": user_id}]}, {"_id": 0})



        files = await cursor.to_list(length=500)







        for f in files:



            if "mtime" in f and hasattr(f["mtime"], "isoformat"):



                f["mtime"] = f["mtime"].isoformat()







        is_3p = "3P_USER" in roles



        if is_3p:



            for f in files:



                f.pop("size", None)



                f["readonly"] = True



    except Exception as e:

        log.error("list_files_error", error=str(e), user=user_id)

        return JSONResponse({"error": "Internal server error"}, status_code=500)







    return JSONResponse({



        "user":                 user_id,



        "roles":                roles,



        "files":                files,



        "can_generate_links":   not is_3p,



        "can_approve_requests": "VCC_USER" in roles,



        "can_upload":           "VCC_USER" in roles or "ZA_USER" in roles,



    })
