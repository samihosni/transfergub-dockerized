from fastapi import FastAPI, Request, HTTPException

import aiofiles

import os



app = FastAPI()



BASE_PATH = "/mnt/remote_tmp"



@app.post("/upload")

async def upload(request: Request):



    upload_path = request.headers.get("X-Upload-Path")

    user_id = request.headers.get("X-User-Id")

    token = request.headers.get("X-Upload-Token")



    if not upload_path or not user_id or not token:

        raise HTTPException(status_code=400, detail="missing headers")



    # SECURITY: ensure path stays inside Lustre mount

    real_base = os.path.realpath(BASE_PATH)

    real_path = os.path.realpath(upload_path)



    if not real_path.startswith(real_base):

        raise HTTPException(status_code=403, detail="invalid upload path")



    # Ensure directory exists

    os.makedirs(os.path.dirname(real_path), exist_ok=True)



    try:

        async with aiofiles.open(real_path, "wb") as f:

            async for chunk in request.stream():

                await f.write(chunk)



    except Exception as e:

        raise HTTPException(status_code=500, detail=str(e))



    return {

        "status": "ok",

        "path": upload_path,

        "user": user_id

    }
