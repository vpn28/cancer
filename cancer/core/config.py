from __future__ import annotations

from pathlib import Path

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="CANCER_",
        env_file=".env",
        extra="ignore",
    )

    app_name: str = "Cancer"
    app_version: str = "0.1.0"
    workspace_root: Path = Field(default_factory=Path.cwd)
    llm_provider: str = "disabled"
    llm_base_url: str = ""
    llm_api_key: str = ""
    llm_model: str = "gpt-4o-mini"
    llm_timeout_seconds: int = 60

    @property
    def cancer_dir(self) -> Path:
        return self.workspace_root / ".cancer"

    @property
    def database_path(self) -> Path:
        return self.cancer_dir / "cancer.db"

    @property
    def database_url(self) -> str:
        return f"sqlite:///{self.database_path.resolve().as_posix()}"
