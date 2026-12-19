from pathlib import Path
from pydantic_settings import BaseSettings, SettingsConfigDict

ROOT_ENV = Path(__file__).resolve().parents[3] / ".env"
DEFAULT_EVIDENCE_DIR = Path(__file__).resolve().parents[2] / "storage" / "evidence"


class Settings(BaseSettings):
    """Application settings loaded from the repository root .env file."""

    APP_ENV: str = "development"
    DATABASE_URL: str = (
        "postgresql+psycopg://cyberuser:replace_with_a_long_random_password@localhost:5432/cybersentinel"
    )
    REDIS_URL: str = "redis://localhost:6379/0"
    SECRET_KEY: str = "change-me-in-production-use-a-long-random-secret-key"
    JWT_ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 60
    EVIDENCE_STORAGE_DIR: Path = DEFAULT_EVIDENCE_DIR
    ZAP_API_URL: str = "http://127.0.0.1:8090"
    ZAP_API_KEY: str = "change-me-zap-api-key"
    SCAN_DEFAULT_TIMEOUT_SECONDS: int = 300
    SCAN_MAX_CONCURRENT_JOBS: int = 2
    NVD_API_KEY: str | None = None
    NVD_TIMEOUT_SECONDS: float = 10.0
    NVD_CACHE_TTL_HOURS: int = 24
    SOC_CORRELATION_WINDOW_SECONDS: int = 300
    SOC_CORRELATION_THRESHOLD: int = 3

    model_config = SettingsConfigDict(
        env_file=ROOT_ENV,
        extra="ignore",
    )


settings = Settings()
