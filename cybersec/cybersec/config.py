import os
from dotenv import load_dotenv

load_dotenv()

GEMINI_API_KEY: str = os.getenv("GEMINI_API_KEY", "")
GEMINI_MODEL: str = os.getenv("GEMINI_MODEL") or "gemini-4-neon"
GEMINI_AUDIT_MODEL: str = os.getenv("GEMINI_AUDIT_MODEL", "gemini-3.5-flash")
GOOGLE_CLOUD_PROJECT: str = os.getenv("GOOGLE_CLOUD_PROJECT", "agente-cosmic")
GOOGLE_CLOUD_LOCATION: str = os.getenv("GOOGLE_CLOUD_LOCATION") or "global"
GEMINI_VERTEX_MODEL: str = os.getenv("GEMINI_VERTEX_MODEL") or "gemini-4-neon"
GEMINI_VERTEX_AUDIT_MODEL: str = os.getenv("GEMINI_VERTEX_AUDIT_MODEL", "gemini-2.5-flash")
ANTHROPIC_VERTEX_PROJECT: str = os.getenv("ANTHROPIC_VERTEX_PROJECT", "agente-cosmic")
ANTHROPIC_VERTEX_REGION: str = os.getenv("ANTHROPIC_VERTEX_REGION", "us-east5")
ANTHROPIC_VERTEX_MODEL: str = os.getenv("ANTHROPIC_VERTEX_MODEL", "claude-sonnet-4-5")
ANTHROPIC_VERTEX_AUDIT_MODEL: str = os.getenv("ANTHROPIC_VERTEX_AUDIT_MODEL", "claude-sonnet-4-5")
OPENAI_COMPAT_BASE_URL: str = os.getenv("OPENAI_COMPAT_BASE_URL", "")
OPENAI_COMPAT_MODEL: str = os.getenv("OPENAI_COMPAT_MODEL", "Qwen/Qwen2.5-Coder-14B-Instruct")
OPENAI_COMPAT_API_KEY: str = os.getenv("OPENAI_COMPAT_API_KEY", "")
MAILGUN_API_KEY: str = os.getenv("MAILGUN_API_KEY", "")
MAILGUN_SENDER_EMAIL: str = os.getenv("MAILGUN_SENDER_EMAIL", "")
MAILGUN_DOMAIN: str = os.getenv("MAILGUN_DOMAIN", "")

# --- LFM3 router (config separada del supervisor/auditor fuerte) ---
LFM3_BASE_URL: str = os.getenv("LFM3_BASE_URL", "http://lfm3:8080/v1")
LFM3_MODEL: str = os.getenv(
    "LFM3_MODEL", "AtomicChat/LFM3-1.7B-Uncensored-GGUF:AD-Q4_K_M"
)
LFM3_MAX_TOKENS: int = int(os.getenv("LFM3_MAX_TOKENS", "256"))

# --- Rutas de Compose (target read-only, artifacts fuera del target) ---
CYBERSEC_ARTIFACTS_DIR: str = os.getenv("CYBERSEC_ARTIFACTS_DIR", "./artifacts")
CYBERSEC_TARGET_PATH: str = os.getenv("CYBERSEC_TARGET_PATH", ".")

# --- Prioridad local (d1-2B en llama-server); vacío = desactivada ---
LOCAL_RANKER_URL: str = os.getenv("LOCAL_RANKER_URL", "")
