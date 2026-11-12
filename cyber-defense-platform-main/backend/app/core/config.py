from pydantic_settings import BaseSettings
from pydantic import model_validator
import bcrypt


class Settings(BaseSettings):
    APP_NAME: str = "CyberDefense"
    DEBUG: bool = True
    SECRET_KEY: str
    ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 480
    DATABASE_URL: str
    REDIS_URL: str

    # Threat intel (optional) it is what it is
    VIRUSTOTAL_API_KEY: str = ""
    ABUSEIPDB_API_KEY: str = ""
    SHODAN_API_KEY: str = ""

    # Email — Resend idk why they don't have a free tier but it's free for now
    RESEND_API_KEY: str = ""
    SMTP_FROM: str = "onboarding@resend.dev"
    FRONTEND_URL: str = "http://localhost:5173"

    # Master password (plain from .env — hashed at startup) best password is a long random string, but this is just for demo purposes
    MASTER_PASSWORD: str = "changeme"
    MASTER_PASSWORD_HASH: str = ""   # computed below, can be overridden from DB dont even try to do that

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