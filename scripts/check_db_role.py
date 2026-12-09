"""Show what the API's database role can and cannot do. Every change is rolled back."""
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from app.db import engine

CHECKS = [
    ("read indicators", "SELECT count(*) FROM indicators", True),
    ("insert an audit entry", "INSERT INTO audit_log (action, outcome) VALUES ('role.check', 'success')", True),
    ("edit the audit log", "UPDATE audit_log SET outcome = 'tampered'", False),
    ("delete the audit log", "DELETE FROM audit_log", False),
    ("rewrite an incident timeline", "DELETE FROM incident_timeline", False),
    ("change the schema version", "UPDATE alembic_version SET version_num = 'x'", False),
    ("create a table", "CREATE TABLE role_check (id int)", False),
    ("drop a table", "DROP TABLE indicators", False),
]


def main() -> None:
    with engine.connect() as conn:
        print("connected as:", conn.execute(text("SELECT current_user")).scalar())
    for label, statement, expected in CHECKS:
        with engine.connect() as conn:
            trans = conn.begin()
            reason = ""
            try:
                conn.execute(text(statement))
                allowed = True
            except DBAPIError as e:
                allowed = False
                reason = str(e.orig).splitlines()[0]
            finally:
                trans.rollback()
        verdict = "OK " if allowed == expected else "BAD"
        print(f"[{verdict}] {label}: {'allowed' if allowed else 'blocked'}{' - ' + reason if reason else ''}")


if __name__ == "__main__":
    main()
