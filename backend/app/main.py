from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import text
from app.api.v1.router import api_router
from app.database.connection import engine

app = FastAPI(
    title="CyberSentinel API",
    description="AI-powered authorized website security assessment platform",
    version="0.2.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(api_router, prefix="/api/v1")


@app.get("/")
def home():
    """Return basic service metadata."""
    return {
        "project": "CyberSentinel",
        "status": "running",
        "version": "0.1.0",
    }


@app.get("/health")
def health():
    """Report API and PostgreSQL database connectivity."""
    try:
        with engine.connect() as connection:
            connection.execute(text("SELECT 1"))
        return {"api": "healthy", "database": "connected"}
    except Exception:
        return {"api": "running", "database": "unavailable"}
