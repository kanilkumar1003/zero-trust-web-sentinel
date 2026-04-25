"""
Configuration management for Zero-Trust Sentinel backend.
Loads settings from environment variables / .env file.
"""

from pydantic_settings import BaseSettings
from typing import Optional


class Settings(BaseSettings):
    """Application settings loaded from environment variables."""

    # Groq (primary — free tier)
    GROQ_API_KEY: str = ""

    # Google Gemini (optional fallback)
    GOOGLE_API_KEY: Optional[str] = None

    # OpenAI (optional fallback)
    OPENAI_API_KEY: Optional[str] = None

    # Azure OpenAI (optional)
    AZURE_OPENAI_API_KEY: Optional[str] = None
    AZURE_OPENAI_ENDPOINT: Optional[str] = None
    AZURE_OPENAI_DEPLOYMENT: Optional[str] = None
    AZURE_OPENAI_API_VERSION: Optional[str] = "2024-02-15-preview"

    # VirusTotal (optional)
    VIRUSTOTAL_API_KEY: Optional[str] = None

    # Server
    HOST: str = "0.0.0.0"
    PORT: int = 8000

    @property
    def use_azure(self) -> bool:
        """Return True if Azure OpenAI credentials are configured."""
        return bool(self.AZURE_OPENAI_API_KEY and self.AZURE_OPENAI_ENDPOINT)

    @property
    def llm_provider(self) -> str:
        """Return the active LLM provider name."""
        if self.GROQ_API_KEY:
            return "groq"
        elif self.GOOGLE_API_KEY:
            return "gemini"
        elif self.use_azure:
            return "azure"
        elif self.OPENAI_API_KEY:
            return "openai"
        return "none"

    model_config = {"env_file": ".env", "env_file_encoding": "utf-8"}


settings = Settings()
