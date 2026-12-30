# cybersec/tests/test_config.py
import os
from importlib import reload
from unittest.mock import patch


def test_config_reads_gemini_key():
    with patch.dict(os.environ, {"GEMINI_API_KEY": "test-key-123"}):
        import cybersec.config as cfg
        reload(cfg)
        assert cfg.GEMINI_API_KEY == "test-key-123"


def test_config_openai_default_empty():
    """El default del código es vacío cuando la variable no está definida.

    load_dotenv() se neutraliza: un .env de desarrollador no forma parte del
    default y, si se recarga el módulo tras borrar la variable del entorno,
    dotenv volvería a inyectarla.
    """
    clean = {k: v for k, v in os.environ.items() if k != "OPENAI_COMPAT_BASE_URL"}
    with patch.dict(os.environ, clean, clear=True):
        with patch("dotenv.load_dotenv", return_value=False):
            import cybersec.config as cfg
            reload(cfg)
            assert cfg.OPENAI_COMPAT_BASE_URL == ""


def test_config_gemini_model_default():
    clean = {k: v for k, v in os.environ.items() if k != "GEMINI_MODEL"}
    with patch.dict(os.environ, clean, clear=True):
        import cybersec.config as cfg
        reload(cfg)
        assert cfg.GEMINI_MODEL == "gemini-4-neon"


def test_config_gemini_model_override():
    with patch.dict(os.environ, {"GEMINI_MODEL": "gemini-2.5-pro"}):
        import cybersec.config as cfg
        reload(cfg)
        assert cfg.GEMINI_MODEL == "gemini-2.5-pro"


def test_config_gemini_audit_model_default():
    clean = {k: v for k, v in os.environ.items() if k != "GEMINI_AUDIT_MODEL"}
    with patch.dict(os.environ, clean, clear=True):
        import cybersec.config as cfg
        reload(cfg)
        assert cfg.GEMINI_AUDIT_MODEL == "gemini-3.5-flash"


def test_config_gemini_audit_model_override():
    with patch.dict(os.environ, {"GEMINI_AUDIT_MODEL": "gemini-2.5-pro"}):
        import cybersec.config as cfg
        reload(cfg)
        assert cfg.GEMINI_AUDIT_MODEL == "gemini-2.5-pro"


def test_lfm3_configuration_is_separate_from_auditor_configuration():
    env = {
        "LFM3_BASE_URL": "http://lfm3:8080/v1",
        "LFM3_MODEL": "AtomicChat/LFM3-1.7B-Uncensored-GGUF:AD-Q4_K_M",
        "LFM3_MAX_TOKENS": "256",
        "OPENAI_COMPAT_BASE_URL": "http://other:9000/v1",
        "OPENAI_COMPAT_MODEL": "qwen-model",
    }
    with patch.dict(os.environ, env, clear=True):
        import cybersec.config as cfg
        reload(cfg)
        # LFM3 tiene su propia configuración
        assert cfg.LFM3_BASE_URL == "http://lfm3:8080/v1"
        assert cfg.LFM3_MODEL == "AtomicChat/LFM3-1.7B-Uncensored-GGUF:AD-Q4_K_M"
        assert cfg.LFM3_MAX_TOKENS == 256
        # El supervisor/auditor sigue usando OPENAI_COMPAT_* de forma independiente
        assert cfg.OPENAI_COMPAT_BASE_URL == "http://other:9000/v1"
        assert cfg.OPENAI_COMPAT_MODEL == "qwen-model"


def test_lfm3_base_url_defaults_to_compose_v1_endpoint():
    clean = {k: v for k, v in os.environ.items() if not k.startswith("LFM3_")}
    with patch.dict(os.environ, clean, clear=True):
        import cybersec.config as cfg
        reload(cfg)
        assert cfg.LFM3_BASE_URL == "http://lfm3:8080/v1"


def test_lfm3_model_default():
    clean = {k: v for k, v in os.environ.items() if not k.startswith("LFM3_")}
    with patch.dict(os.environ, clean, clear=True):
        import cybersec.config as cfg
        reload(cfg)
        assert cfg.LFM3_MODEL == "AtomicChat/LFM3-1.7B-Uncensored-GGUF:AD-Q4_K_M"


def test_lfm3_max_tokens_default():
    clean = {k: v for k, v in os.environ.items() if not k.startswith("LFM3_")}
    with patch.dict(os.environ, clean, clear=True):
        import cybersec.config as cfg
        reload(cfg)
        assert cfg.LFM3_MAX_TOKENS == 256
