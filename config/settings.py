"""Vigil settings. All secrets and infra come from the environment (see .env.example)."""
import os
from pathlib import Path

import dj_database_url
from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent.parent
load_dotenv(BASE_DIR / ".env")


def env_bool(name: str, default: bool = False) -> bool:
    return os.getenv(name, str(default)).lower() in {"1", "true", "yes", "on"}


SECRET_KEY = os.getenv("DJANGO_SECRET_KEY", "dev-insecure-change-me")
DEBUG = env_bool("DJANGO_DEBUG", True)
ALLOWED_HOSTS = os.getenv("DJANGO_ALLOWED_HOSTS", "localhost,127.0.0.1").split(",")

INSTALLED_APPS = [
    "django.contrib.admin",
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "django.contrib.sessions",
    "django.contrib.messages",
    "django.contrib.staticfiles",
    "rest_framework",
    "alerts",
    "enrichment",
    "llm",
    "triage",
    "memory",
    "detection",
]

MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "django.contrib.messages.middleware.MessageMiddleware",
    "django.middleware.clickjacking.XFrameOptionsMiddleware",
]

ROOT_URLCONF = "config.urls"
TEMPLATES = [
    {
        "BACKEND": "django.template.backends.django.DjangoTemplates",
        "DIRS": [],
        "APP_DIRS": True,
        "OPTIONS": {
            "context_processors": [
                "django.template.context_processors.request",
                "django.contrib.auth.context_processors.auth",
                "django.contrib.messages.context_processors.messages",
            ]
        },
    }
]
WSGI_APPLICATION = "config.wsgi.application"

# Postgres (+pgvector) in docker-compose; SQLite fallback for local tests.
DATABASES = {
    "default": dj_database_url.config(
        default=f"sqlite:///{BASE_DIR / 'db.sqlite3'}", conn_max_age=60
    )
}
USING_POSTGRES = DATABASES["default"]["ENGINE"].endswith("postgresql")

DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"
LANGUAGE_CODE = "en-gb"
TIME_ZONE = "Europe/London"
USE_I18N = True
USE_TZ = True
STATIC_URL = "static/"

REST_FRAMEWORK = {
    "DEFAULT_AUTHENTICATION_CLASSES": ["alerts.auth.IngestTokenAuthentication"],
    "DEFAULT_PERMISSION_CLASSES": ["rest_framework.permissions.IsAuthenticated"],
}
VIGIL_INGEST_TOKEN = os.getenv("VIGIL_INGEST_TOKEN", "dev-token")

# --- Celery / Redis -------------------------------------------------------
REDIS_URL = os.getenv("REDIS_URL", "redis://localhost:6379/0")
CELERY_BROKER_URL = REDIS_URL
CELERY_RESULT_BACKEND = REDIS_URL
CELERY_TASK_ALWAYS_EAGER = env_bool("CELERY_TASK_ALWAYS_EAGER", False)
CELERY_TASK_ACKS_LATE = True
CELERY_WORKER_PREFETCH_MULTIPLIER = 1

CACHES = {
    "default": (
        {"BACKEND": "django.core.cache.backends.redis.RedisCache", "LOCATION": REDIS_URL}
        if not env_bool("VIGIL_LOCMEM_CACHE", False)
        else {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}
    )
}

# --- Enrichment -----------------------------------------------------------
VIRUSTOTAL_API_KEY = os.getenv("VIRUSTOTAL_API_KEY", "")
ABUSEIPDB_API_KEY = os.getenv("ABUSEIPDB_API_KEY", "")
GREYNOISE_API_KEY = os.getenv("GREYNOISE_API_KEY", "")
ENRICHMENT_CACHE_SECONDS = int(os.getenv("ENRICHMENT_CACHE_SECONDS", "21600"))  # 6h
ENRICHMENT_TIMEOUT_SECONDS = float(os.getenv("ENRICHMENT_TIMEOUT_SECONDS", "8"))

# --- LLM routing ----------------------------------------------------------
# Format "provider:model". Fast tier triages everything; strong tier only on escalation.
LLM_FAST_MODEL = os.getenv("LLM_FAST_MODEL", "mock:fast")
LLM_STRONG_MODEL = os.getenv("LLM_STRONG_MODEL", "mock:strong")
ANTHROPIC_API_KEY = os.getenv("ANTHROPIC_API_KEY", "")
OPENAI_API_KEY = os.getenv("OPENAI_API_KEY", "")
# Escalate to the strong tier when fast-tier confidence is below this.
TRIAGE_ESCALATION_CONFIDENCE = float(os.getenv("TRIAGE_ESCALATION_CONFIDENCE", "0.75"))
# Always escalate alerts at or above this severity (1-5).
TRIAGE_ESCALATION_SEVERITY = int(os.getenv("TRIAGE_ESCALATION_SEVERITY", "5"))
# Hard per-alert budget in USD; strong tier is skipped if it would exceed it.
TRIAGE_MAX_COST_USD = float(os.getenv("TRIAGE_MAX_COST_USD", "0.05"))

# --- Alert memory (pgvector) ----------------------------------------------
# "hash" = free offline embedder; or "openai:text-embedding-3-small" (requested at EMBEDDING_DIM).
EMBEDDING_MODEL = os.getenv("EMBEDDING_MODEL", "hash")
EMBEDDING_DIM = 256  # fixed: matches the vector(256) column
MEMORY_TOP_K = int(os.getenv("MEMORY_TOP_K", "3"))
MEMORY_MIN_SIMILARITY = float(os.getenv("MEMORY_MIN_SIMILARITY", "0.8"))
MEMORY_SCAN_LIMIT = 5000  # non-Postgres fallback only
