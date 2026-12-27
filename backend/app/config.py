"""Application configuration with validation.

Values fall back to secure development defaults and can be overridden through
environment variables. Real secrets must never be stored in this file or
committed to version control.

Environment variable names (see root ``.env.example``):
``APP_NAME``, ``APP_VERSION``, ``API_PREFIX``, ``FRONTEND_ORIGIN``,
``BACKEND_HOST``, ``BACKEND_PORT``.
"""

from pathlib import Path

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


def default_audit_db_path() -> str:
    # backend/audit/promptfence_audit.db, independent of the process cwd.
    return str(Path(__file__).resolve().parents[1] / "audit" / "promptfence_audit.db")


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = Field(default="PromptFence", min_length=1)
    app_version: str = Field(default="0.1.0", min_length=1)
    api_prefix: str = Field(default="/api", min_length=1)
    frontend_origin: str = Field(default="http://localhost:5173", min_length=1)
    backend_host: str = Field(default="127.0.0.1", min_length=1)
    backend_port: int = Field(default=8000, ge=1, le=65535)
    audit_db_path: str = Field(default_factory=default_audit_db_path)

    @field_validator("audit_db_path")
    @classmethod
    def _audit_path_must_be_absolute(cls, value: str) -> str:
        path = Path(value).expanduser()
        if not path.is_absolute():
            path = (Path.cwd() / path).resolve()
        return str(path)

    @field_validator("api_prefix")
    @classmethod
    def api_prefix_must_start_with_slash(cls, value: str) -> str:
        if not value.startswith("/"):
            raise ValueError("api_prefix must start with '/'")
        return value

    @field_validator("frontend_origin")
    @classmethod
    def frontend_origin_must_be_valid_url(cls, value: str) -> str:
        if not value.startswith(("http://", "https://")):
            raise ValueError("frontend_origin must be an absolute URL")
        return value.rstrip("/")


settings = Settings()