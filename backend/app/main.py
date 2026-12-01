import redis
from elasticsearch import Elasticsearch
from fastapi import FastAPI
from sqlalchemy import text

from app.config import Settings
from app.db import engine
from app.routers import admin, auth

settings = Settings()
app = FastAPI(title="ThreatLens API", version="0.2.0")
app.include_router(auth.router)
app.include_router(admin.router)

redis_client = redis.Redis.from_url(settings.redis_url)
es_client = Elasticsearch(settings.es_url)


@app.get("/health")
def health():
    deps = {}

    try:
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))
        deps["postgres"] = "ok"
    except Exception as e:
        deps["postgres"] = f"error: {type(e).__name__}"

    try:
        deps["redis"] = "ok" if redis_client.ping() else "error"
    except Exception as e:
        deps["redis"] = f"error: {type(e).__name__}"

    try:
        deps["elasticsearch"] = "ok" if es_client.ping() else "error"
    except Exception as e:
        deps["elasticsearch"] = f"error: {type(e).__name__}"

    overall = "ok" if all(v == "ok" for v in deps.values()) else "degraded"
    return {"service": "threatlens-api", "status": overall, "dependencies": deps}
