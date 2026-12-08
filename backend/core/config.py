# core/config.py
from pydantic_settings import BaseSettings
from pydantic import field_validator
from functools import lru_cache
from typing import List


class Settings(BaseSettings):
    # ── App ───────────────────────────────────────────────────────────────────
    APP_NAME: str = "CTI Platform"
    DEBUG: bool = False
    FRONTEND_ORIGINS: List[str] = ["http://localhost:5173", "http://localhost:3000"]

    # ── Auth / JWT ────────────────────────────────────────────────────────────
    # IMPORTANT: Set a strong random secret in production .env
    JWT_SECRET: str = "change-this-to-a-random-secret-in-production"
    JWT_EXPIRE_HOURS: int = 8

    @field_validator("JWT_SECRET")
    @classmethod
    def warn_default_secret(cls, v):
        import logging
        import secrets
        if not v or v == "change-this-to-a-random-secret-in-production":
            # The default secret is public (it's in this repo), so anyone could
            # forge an admin token with it. Use a random per-process secret
            # instead: users are logged out on restart until JWT_SECRET is set.
            logging.getLogger(__name__).warning(
                "SECURITY WARNING: JWT_SECRET is not set. Using a random secret for this process; "
                "sessions will not survive a restart. Set JWT_SECRET in .env. "
                "Generate one with: python -c \"import secrets; print(secrets.token_hex(32))\""
            )
            return secrets.token_hex(32)
        return v

    # ── Database ──────────────────────────────────────────────────────────────
    DATABASE_URL: str = "postgresql+asyncpg://cti:ctipassword@localhost:5432/ctidb"

    # ── Redis / Celery ────────────────────────────────────────────────────────
    REDIS_URL: str = "redis://localhost:6379/0"

    # ── LLM ───────────────────────────────────────────────────────────────────
    ANTHROPIC_API_KEY: str = ""
    GEMINI_API_KEY: str = ""
    GOOGLE_CLOUD_PROJECT: str = ""
    GOOGLE_CLOUD_LOCATION: str = "us-central1"
    GOOGLE_APPLICATION_CREDENTIALS: str = ""
    VERTEX_MODEL: str = "gemini-2.0-flash"
    CLAUDE_MODEL: str = "claude-sonnet-4-5"
    OPENAI_API_KEY: str = ""
    OPENAI_MODEL: str = "gpt-4o"
    MAX_REPORT_TOKENS: int = 4096

    # ── Azure OpenAI ──────────────────────────────────────────────────────────
    AZURE_OPENAI_ENDPOINT:    str = ""
    AZURE_OPENAI_API_KEY:     str = ""
    AZURE_OPENAI_API_VERSION: str = "2024-12-01-preview"
    AZURE_OPENAI_DEPLOYMENT:  str = "gpt-4o-CTI"
    AI_ASSET_MATCH_CAP:       int = 30
    # Per-CVE borderline matching via Azure (see workers.tasks). Off by default.
    AI_BORDERLINE_ENABLED:    bool = False

    # ── Scheduled AI screening of new CVEs against client assets ─────────────
    # Every AI_SCREEN_INTERVAL_HOURS, CVEs ingested in the last
    # AI_SCREEN_LOOKBACK_DAYS that have not been screened yet are sent, in
    # batches, to a low-cost model together with the client asset list.
    AI_SCREEN_ENABLED: bool = True
    # "openai" = api.openai.com with OPENAI_API_KEY; "azure" = your Azure OpenAI
    # resource with AZURE_OPENAI_* and AI_SCREEN_AZURE_DEPLOYMENT
    AI_SCREEN_PROVIDER: str = "openai"
    AI_SCREEN_AZURE_DEPLOYMENT: str = ""          # "" = AZURE_OPENAI_DEPLOYMENT
    AI_SCREEN_MODEL: str = "gpt-6-luna"           # cheapest current OpenAI text model
    AI_SCREEN_REASONING_EFFORT: str = "low"       # "" to omit (non-reasoning models)
    AI_SCREEN_FALLBACK_MODEL: str = ""            # tried if AI_SCREEN_MODEL is rejected; "" = OPENAI_MODEL
    AI_SCREEN_INTERVAL_HOURS: int = 3
    AI_SCREEN_LOOKBACK_DAYS: int = 3              # don't screen the historic backlog
    AI_SCREEN_MAX_CVES_PER_RUN: int = 200         # cost cap per run
    AI_SCREEN_CVES_PER_CALL: int = 20
    # Each CVE is sent only with its candidate assets (shared product/vendor
    # word, same vendor family, or nearest by embedding), not the whole inventory.
    AI_SCREEN_MAX_CANDIDATES: int = 15
    AI_SCREEN_SEMANTIC_CANDIDATES: int = 5        # nearest assets by embedding added per CVE (0 = off)
    AI_SCREEN_SEMANTIC_MIN_SIM: float = 0.45
    # Microsoft guardrail for the scheduled AI check only: Microsoft/Windows
    # CVEs and Microsoft assets are not sent (Patch Tuesday covers them).
    # Local matching and alerts are not affected.
    AI_SCREEN_SKIP_MICROSOFT: bool = True
    AI_SCREEN_ASSETS_PER_CALL: int = 0            # deprecated, ignored (kept so old .env files still load)
    AI_SCREEN_MAX_ATTEMPTS: int = 3
    AI_SCREEN_MIN_CONFIDENCE: float = 0.7         # to label/create alerts from a MATCHED verdict
    AI_SCREEN_CREATE_ALERTS: bool = True          # create pending alerts the matcher missed

    # ── Embedding model ───────────────────────────────────────────────────────
    # all-mpnet-base-v2: 768-dim, CPU-friendly, strong technical language understanding
    EMBEDDING_MODEL: str = "all-mpnet-base-v2"
    SEMANTIC_MATCH_THRESHOLD: float = 0.55
    CPE_MATCH_BOOST: float = 1.0

    # ── CTI Feed polling ──────────────────────────────────────────────────────
    NVD_API_KEY: str = ""
    NVD_BASE_URL: str = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    EPSS_API_URL: str = "https://api.first.org/data/v1/epss"
    CISA_KEV_URL: str = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

    MIN_SEVERITY: str = "HIGH"
    INITIAL_LOOKBACK_DAYS: int = 3
    POLL_NVD_CRON: str = "0 */6 * * *"
    POLL_CISA_CRON: str = "30 */6 * * *"
    POLL_RSS_CRON: str = "*/30 * * * *"
    POLL_EPSS_CRON: str = "0 4 * * *"

    # ── RSS Feeds ─────────────────────────────────────────────────────────────
    RSS_FEEDS: List[str] = [
        "https://feeds.feedburner.com/TheHackersNews",
        "https://www.bleepingcomputer.com/feed/",
        "https://www.securityweek.com/feed",
        "https://packetstormsecurity.com/headlines.xml",
        "https://www.exploit-db.com/rss.xml",
        "https://seclists.org/rss/fulldisclosure.rss",
        "https://feeds.feedburner.com/securityweek",
        "https://www.rapid7.com/blog/tag/vulnerability-disclosure/rss/",
        "https://tools.cisco.com/security/center/rss.x?cat=High",
    ]

    # ── Report generation ─────────────────────────────────────────────────────
    REPORT_OUTPUT_DIR: str = "generated_reports"
    SAMPLE_REPORTS_DIR: str = "sample_reports"
    RAG_NUM_EXAMPLES: int = 3
    RAG_MIN_SIMILARITY: float = 0.4

    # ── SMTP ──────────────────────────────────────────────────────────────────
    SMTP_HOST: str = "smtp.gmail.com"
    SMTP_PORT: int = 587
    SMTP_USER: str = ""
    SMTP_PASS: str = ""
    EMAIL_FROM: str = "CTI Security Team <cti@yoursoc.com>"
    SMTP_TENANT_ID:     str = ""
    SMTP_CLIENT_ID:     str = ""
    SMTP_CLIENT_SECRET: str = ""
    # Safety switch: when set, ALL outgoing mail goes only to these addresses
    # (comma separated). Use while testing so clients are never emailed.
    EMAIL_REDIRECT_TO: str = ""

    class Config:
        env_file = ".env"
        case_sensitive = True


@lru_cache()
def get_settings() -> Settings:
    return Settings()

settings = get_settings()

SEVERITY_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "NONE": 0}
