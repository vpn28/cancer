from __future__ import annotations

from pathlib import Path

from pydantic import AliasChoices, Field
from pydantic_settings import BaseSettings, SettingsConfigDict

try:
    # single source-of-truth for package version
    from cancer.version import __version__ as PACKAGE_VERSION
except Exception:
    PACKAGE_VERSION = "0.0.0"


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="CANCER_",
        env_file=".env",
        extra="ignore",
        populate_by_name=True,
    )

    app_name: str = "Cancer"
    app_version: str = PACKAGE_VERSION
    workspace_root: Path = Field(
        default_factory=Path.cwd,
        validation_alias=AliasChoices("CANCER_WORKSPACE", "CANCER_WORKSPACE_ROOT"),
    )
    db_url: str = Field(default="", validation_alias=AliasChoices("CANCER_DB_URL"))
    llm_provider: str = "disabled"
    llm_base_url: str = ""
    llm_api_key: str = ""
    llm_model: str = "gpt-4o-mini"
    llm_timeout_seconds: int = 60
    log_level: str = "INFO"
    ghidra_enabled: bool = False
    ghidra_home: Path | str = ""
    ghidra_headless_path: Path | str = ""
    ghidra_timeout_seconds: int = 900
    # Go runner (optional)
    runner_enabled: bool = False
    runner_path: str = ""
    runner_timeout_seconds: int = 3600

    @property
    def cancer_dir(self) -> Path:
        return self.workspace_root / ".cancer"

    @property
    def database_path(self) -> Path:
        return self.cancer_dir / "cancer.db"

    @property
    def database_url(self) -> str:
        if self.db_url:
            return self.db_url
        return f"sqlite:///{self.database_path.resolve().as_posix()}"
