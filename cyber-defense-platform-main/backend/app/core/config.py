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

    # "production" refuses to start with default/weak secrets
    AEGIS_ENV: str = "development"

    # Response safety. Defensive actions (block/isolate) may target any public IP
    # EXCEPT protected ones; pseudo-attack modules may ONLY touch LAB_CIDRS.
    PROTECTED_IPS: str = ""                      # comma-separated: gateway, DNS, the API host, admin workstation...
    LAB_CIDRS: str = "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16"
    RESPONSE_TTL_MINUTES: int = 60               # blocks auto-expire (rolled back) after this
    RATE_LIMIT_PPS: int = 20                     # per-source packets/sec before drop (Linux hashlimit)
    RATE_LIMIT_FALLBACK_BLOCK: bool = False      # Windows has no throttle; True = block instead
    AEGIS_ENFORCE: bool = False                  # Linux iptables enforcement (needs root)

    # Evidence / honeypot / sandbox
    HONEYPOT_REDIRECT_TO: str = ""               # ip:port of the lab honeypot (must be inside LAB_CIDRS)
    EVIDENCE_DIR: str = "app/evidence"
    PCAP_RING_DIR: str = ""                      # rolling capture dir (tcpdump -G ... -w), used to carve incident PCAPs
    HONEYPOT_TOKEN: str = ""                     # shared secret for POST /v1/honeypot/events
    METRICS_TOKEN: str = ""                      # if set, /metrics requires this bearer token
    CUCKOO_URL: str = ""                         # e.g. http://127.0.0.1:8090 ; empty = sandbox disabled
    CUCKOO_TOKEN: str = ""

    # Signature lifecycle
    # Backend on Windows + Suricata in WSL2: set to e.g. "wsl -d Ubuntu-Suricata --" so every suricata/suricatasc
    # call is routed into the distro (Windows paths are translated to /mnt/<drive>/...).
    SURICATA_EXEC_PREFIX: str = ""
    SURICATA_BIN: str = "suricata"
    SURICATA_CONFIG: str = "/etc/suricata/suricata.yaml"
    SURICATA_RULES_FILE: str = "/var/lib/suricata/rules/aegis-local.rules"
    SURICATASC_BIN: str = "suricatasc"
    SURICATA_SOCKET: str = ""                    # unix-command socket; empty = auto-detect common paths
    SIG_RELOAD_TIMEOUT: int = 40                 # seconds to wait for the engine to finish a (non-blocking) reload
    SIG_CORPUS_DIR: str = "app/corpus"           # corpus/positive/*.pcap , corpus/benign/*.pcap
    SIG_MIN_RECALL: float = 0.8
    SIG_MAX_BENIGN_ALERTS: int = 0
    SIG_AUTOVALIDATE: bool = True               # validate template signatures in the background as soon as they are created
    SIG_LLM_ENABLED: bool = False
    SIG_CANARY_WINDOW_MIN: int = 60
    SIG_ROLLBACK_FP_RATIO: float = 0.3
    SIG_ROLLBACK_MAX_ALERTS_PER_MIN: int = 30

    # Reverse proxies whose X-Forwarded-For is trusted (comma-separated IPs/CIDRs). Empty = never trust it.
    TRUSTED_PROXIES: str = ""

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

    @model_validator(mode="after")
    def production_guard(self) -> "Settings":
        if self.AEGIS_ENV.lower() == "production":
            problems = []
            if self.DEBUG:
                problems.append("DEBUG must be false")
            if len(self.SECRET_KEY) < 32 or self.SECRET_KEY.lower().startswith(("change", "secret", "test")):
                problems.append("SECRET_KEY must be a random string of 32+ chars")
            if self.MASTER_PASSWORD in ("", "changeme", "change-me"):
                problems.append("MASTER_PASSWORD must be changed from the default")
            if "*" in self.CORS_ORIGINS:
                problems.append("CORS_ORIGINS must be an explicit allowlist, not '*'")
            if problems:
                raise ValueError("Refusing to start in production: " + "; ".join(problems))
        return self

    class Config:
        env_file = ".env"
        extra = "ignore"


settings = Settings()