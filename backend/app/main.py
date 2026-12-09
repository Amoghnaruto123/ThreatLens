from contextlib import asynccontextmanager

import redis
from elasticsearch import Elasticsearch
from fastapi import FastAPI, Request
from sqlalchemy import text

from app.config import Settings
from app.db import engine
from app.routers import admin, auth, feeds_api, indicators, scoring_api, enrichment_api, search_api, indicator_edit, alerts_api, incidents_api, realtime_api, dashboard_api, export_api, reports_api, hash_api, domain_api, dashboard_api
from app.scheduler import start_scheduler, stop_scheduler

settings = Settings()


@asynccontextmanager
async def lifespan(app: FastAPI):
    start_scheduler()
    yield
    stop_scheduler()


app = FastAPI(title="ThreatLens API", version="0.4.0", lifespan=lifespan)
@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    if request.url.path.startswith("/api/"):
        response.headers.setdefault("Cache-Control", "no-store")
    return response


app.include_router(auth.router)
app.include_router(admin.router)
app.include_router(indicators.router)
app.include_router(feeds_api.router)
app.include_router(scoring_api.router)
app.include_router(enrichment_api.router)
app.include_router(search_api.router)
app.include_router(indicator_edit.router)
app.include_router(alerts_api.router)
app.include_router(incidents_api.router)
app.include_router(realtime_api.router)
app.include_router(dashboard_api.router)
app.include_router(export_api.router)
app.include_router(reports_api.router)
app.include_router(hash_api.router)
app.include_router(domain_api.router)
app.include_router(dashboard_api.router)
app.include_router(export_api.router)
app.include_router(reports_api.router)
app.include_router(hash_api.router)
app.include_router(domain_api.router)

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
