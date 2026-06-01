from enum import Enum

from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class AppMode(str, Enum):
    DEV = "DEV"
    PROD = "PROD"


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    mode: str = "DEV"
    docs_user: str = "docs_admin"
    docs_password: str = "docs_secret"

    database_url: str = "postgresql://postgres:postgres@localhost:5432/trsp_kr3"

    jwt_secret_key: str = "dev-secret-key-change-in-production"
    jwt_algorithm: str = "HS256"
    jwt_expire_minutes: int = 30

    basic_auth_user: str = "admin"
    basic_auth_password: str = "secret"

    @field_validator("mode")
    @classmethod
    def validate_mode(cls, value: str) -> str:
        normalized = value.strip().upper()
        if normalized not in {AppMode.DEV.value, AppMode.PROD.value}:
            raise ValueError(
                f"Invalid MODE '{value}'. Allowed values: DEV, PROD."
            )
        return normalized

    @property
    def is_dev(self) -> bool:
        return self.mode == AppMode.DEV.value

    @property
    def is_prod(self) -> bool:
        return self.mode == AppMode.PROD.value


settings = Settings()
