from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    postgres_user: str = "threatlens"
    postgres_password: str
    postgres_db: str = "threatlens"
    postgres_host: str = "localhost"
    postgres_port: int = 5432
    redis_url: str = "redis://localhost:6379/0"
    es_url: str = "http://localhost:9200"

    model_config = SettingsConfigDict(env_file=".env", extra="ignore")
