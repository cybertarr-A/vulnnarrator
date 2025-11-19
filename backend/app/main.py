# backend/app/main.py

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
import logging

from app.db.database import Base, engine
from app.routers.findings import router as findings_router
from app.routers.report import router as report_router


logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - [%(levelname)s] - %(message)s"
)
logger = logging.getLogger(__name__)


def create_app():
    app = FastAPI(
        title="VulnNarrator API",
        description="AI-based vulnerability triage and reporting system",
        version="0.1.0"
    )

    # Create database tables
    Base.metadata.create_all(bind=engine)
    logger.info("Database tables created / verified.")

    # CORS setup
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    # -------------------------
    # Routers
    # -------------------------
    app.include_router(
        findings_router,
        prefix="/v1/findings",
        tags=["Findings"]
    )

    app.include_router(
        report_router,
        prefix="/v1/report",
        tags=["Report Generator"]
    )

    # -------------------------
    # Health endpoint
    # -------------------------
    @app.get("/health")
    async def health():
        return {"status": "ok", "message": "VulnNarrator backend running"}

    # -------------------------
    # Startup / Shutdown
    # -------------------------
    @app.on_event("startup")
    async def startup_event():
        logger.info("🚀 VulnNarrator backend started successfully.")

    @app.on_event("shutdown")
    async def shutdown_event():
        logger.info("🛑 VulnNarrator backend is shutting down.")

    return app


app = create_app()
