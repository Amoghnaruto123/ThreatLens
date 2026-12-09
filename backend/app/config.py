from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict

ENV_FILE = Path(__file__).resolve().parents[2] / ".env"


class Settings(BaseSettings):
    postgres_user: str = "threatlens"
    postgres_password: str
    postgres_db: str = "threatlens"
    postgres_host: str = "localhost"
    postgres_port: int = 5432
    redis_url: str = "redis://localhost:6379/0"
    es_url: str = "http://localhost:9200"

    jwt_secret: str
    jwt_algorithm: str = "HS256"
    access_token_minutes: int = 15
    refresh_token_days: int = 7

    abusech_auth_key: str | None = None
    scheduler_enabled: bool = True
    cookie_secure: bool = False
    app_db_user: str | None = None
    app_db_password: str | None = None
    abuseipdb_key: str | None = None

    model_config = SettingsConfigDict(env_file=str(ENV_FILE), extra="ignore")
