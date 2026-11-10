from pydantic_settings import BaseSettings
from pydantic import model_validator
import bcrypt


class Settings(BaseSettings):
    APP_NAME: str = "CyberDefense"
    DEBUG: bool = False
    SECRET_KEY: str
    ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 480
    DATABASE_URL: str
    REDIS_URL: str = ""   # reserved; nothing in the backend requires Redis yet

    # CORS: comma-separated origins. "*" is only acceptable for local development.
    CORS_ORIGINS: str = "http://localhost:5173,http://127.0.0.1:5173"

    # Local LLM (Ollama)
    OLLAMA_URL: str = "http://localhost:11434"
    OLLAMA_MODEL: str = "llama3.1"
    OLLAMA_TIMEOUT: int = 120

    # CVE scanning
    TRIVY_BIN: str = "trivy"
    CVE_CACHE_HOURS: int = 6
    CVE_AUTOSCAN: bool = True

    # Threat intel (optional)
    VIRUSTOTAL_API_KEY: str = ""
    ABUSEIPDB_API_KEY: str = ""
    SHODAN_API_KEY: str = ""

    # Email — Resend
    RESEND_API_KEY: str = ""
    SMTP_FROM: str = "onboarding@resend.dev"
    FRONTEND_URL: str = "http://localhost:5173"

    # Master password (plain from .env — hashed at startup)
    MASTER_PASSWORD: str = "changeme"
    MASTER_PASSWORD_HASH: str = ""   # computed below, can be overridden from DB

    @model_validator(mode="after")
    def hash_master_password(self) -> "Settings":
        if not self.MASTER_PASSWORD_HASH:
            pwd_bytes = self.MASTER_PASSWORD.encode("utf-8")
            self.MASTER_PASSWORD_HASH = bcrypt.hashpw(
                pwd_bytes, bcrypt.gensalt()
            ).decode("utf-8")
        return self

    class Config:
        env_file = ".env"


settings = Settings()