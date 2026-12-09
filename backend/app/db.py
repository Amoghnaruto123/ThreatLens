from sqlalchemy import create_engine
from sqlalchemy.engine import URL
from sqlalchemy.orm import DeclarativeBase, sessionmaker

from app.config import Settings

settings = Settings()


def _url(user: str, password: str) -> URL:
    return URL.create(
        "postgresql+psycopg",
        username=user,
        password=password,
        host=settings.postgres_host,
        port=settings.postgres_port,
        database=settings.postgres_db,
    )


# The schema owner is used only for migrations and admin scripts.
owner_url = _url(settings.postgres_user, settings.postgres_password)

# The API runs as a least-privilege role when one is configured.
if settings.app_db_user and settings.app_db_password:
    db_url = _url(settings.app_db_user, settings.app_db_password)
else:
    db_url = owner_url

engine = create_engine(db_url, pool_pre_ping=True)
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False)


class Base(DeclarativeBase):
    pass


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
