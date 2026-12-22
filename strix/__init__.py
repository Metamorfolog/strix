import os


# LiteLLM loads .env on import unless LITELLM_MODE is set to "PRODUCTION".
os.environ.setdefault("LITELLM_MODE", "PRODUCTION")
