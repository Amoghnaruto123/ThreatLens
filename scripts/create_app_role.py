"""Create (or re-sync) the least-privilege PostgreSQL role the API runs as. Safe to run more than once."""
import secrets
from pathlib import Path

import psycopg
from psycopg import sql

from app.config import Settings

ROLE = "threatlens_app"
ENV_FILE = Path(__file__).resolve().parents[1] / ".env"

GRANTS = [
    "GRANT CONNECT ON DATABASE {db} TO {role}",
    "GRANT USAGE ON SCHEMA public TO {role}",
    "GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO {role}",
    "REVOKE UPDATE, DELETE, TRUNCATE ON audit_log, incident_timeline FROM {role}",
    "REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON alembic_version FROM {role}",
    "GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO {role}",
    "ALTER DEFAULT PRIVILEGES FOR ROLE {owner} IN SCHEMA public GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO {role}",
    "ALTER DEFAULT PRIVILEGES FOR ROLE {owner} IN SCHEMA public GRANT USAGE, SELECT ON SEQUENCES TO {role}",
]


def env_value(name: str) -> str | None:
    for line in ENV_FILE.read_text(encoding="ascii").splitlines():
        if line.startswith(f"{name}="):
            return line.split("=", 1)[1].strip()
    return None


def main() -> None:
    s = Settings()
    password = env_value("APP_DB_PASSWORD")
    is_new = password is None
    if is_new:
        password = secrets.token_urlsafe(24)

    with psycopg.connect(
        host=s.postgres_host, port=s.postgres_port, dbname=s.postgres_db,
        user=s.postgres_user, password=s.postgres_password, autocommit=True,
    ) as conn:
        exists = conn.execute("SELECT 1 FROM pg_roles WHERE rolname = %s", (ROLE,)).fetchone()
        verb = "ALTER" if exists else "CREATE"
        conn.execute(
            sql.SQL(verb + " ROLE {} LOGIN PASSWORD {}").format(sql.Identifier(ROLE), sql.Literal(password))
        )
        for statement in GRANTS:
            conn.execute(
                sql.SQL(statement).format(
                    role=sql.Identifier(ROLE),
                    db=sql.Identifier(s.postgres_db),
                    owner=sql.Identifier(s.postgres_user),
                )
            )

    if is_new:
        with ENV_FILE.open("a", encoding="ascii") as f:
            f.write(f"\nAPP_DB_USER={ROLE}\nAPP_DB_PASSWORD={password}\n")
    print(f"Role {ROLE} {'created' if verb == 'CREATE' else 'updated'}; credentials {'added to' if is_new else 'already in'} .env")


if __name__ == "__main__":
    main()
