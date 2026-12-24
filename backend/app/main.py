"""FastAPI application entry point."""

from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api import ai, audits, auth, compliance, configurations, dashboard, devices, reports, settings as settings_api
from app.config import get_settings
from app.core.exceptions import register_exception_handlers
from app.core.logging_config import configure_logging
from app.database import SessionLocal, init_db
from app.seed import seed_demo_data


@asynccontextmanager
async def lifespan(_app: FastAPI):
    cfg = get_settings()
    configure_logging(cfg.DEBUG)
    init_db()
    with SessionLocal() as db:
        seed_demo_data(db)
    yield


def create_app() -> FastAPI:
    cfg = get_settings()
    app = FastAPI(
        title=cfg.APP_NAME,
        version=cfg.APP_VERSION,
        description=(
            "Read-only, deterministic multi-vendor network security compliance auditor "
            "supporting Cisco IOS and Fortinet FortiGate, with Google Gemini AI explanations "
            "and ReportLab PDF reporting."
        ),
        lifespan=lifespan,
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=cfg.cors_origin_list,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type"],
    )

    register_exception_handlers(app)

    app.include_router(settings_api.router)
    app.include_router(auth.router)
    app.include_router(dashboard.router)
    app.include_router(devices.router)
    app.include_router(configurations.router)
    app.include_router(audits.router)
    app.include_router(compliance.router)
    app.include_router(ai.router)
    app.include_router(reports.router)

    @app.get("/", tags=["System"])
    def root() -> dict:
        return {
            "name": cfg.APP_NAME,
            "version": cfg.APP_VERSION,
            "docs": "/docs",
            "health": "/api/health",
        }

    return app


app = create_app()
