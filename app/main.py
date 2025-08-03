# app/main.py

from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import JSONResponse
import uvicorn
from app.analyze_site import run_recon

app = FastAPI(title="SuperRecon API", version="3.0.0")

@app.get("/recon")
async def perform_recon_get(url: str = Query(..., description="Target URL")):
    try:
        result = await run_recon(url)
        return JSONResponse(result)
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@app.post("/recon")
async def perform_recon_post(payload: dict):
    url = payload.get("url")
    if not url:
        raise HTTPException(status_code=400, detail="Missing 'url'")
    try:
        result = await run_recon(url)
        return JSONResponse(result)
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

if __name__ == "__main__":
    uvicorn.run("app.main:app", host="0.0.0.0", port=80)
