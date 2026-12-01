import getpass
import sys

from sqlalchemy import select

from app.db import SessionLocal
from app.models import Role, User
from app.permissions import ROLE_DESCRIPTIONS
from app.security import hash_password


def main() -> None:
    with SessionLocal() as db:
        for name, description in ROLE_DESCRIPTIONS.items():
            if db.scalar(select(Role).where(Role.name == name)) is None:
                db.add(Role(name=name, description=description))
        db.commit()
        print("Roles ready:", ", ".join(ROLE_DESCRIPTIONS))

        if db.scalar(select(User).where(User.username == "admin")) is not None:
            print("Admin user already exists - nothing to do.")
            return

        password = getpass.getpass("Choose an admin password (min 12 chars): ")
        if len(password) < 12:
            print("Password too short.")
            sys.exit(1)
        if password != getpass.getpass("Confirm password: "):
            print("Passwords do not match.")
            sys.exit(1)

        admin_role = db.scalar(select(Role).where(Role.name == "administrator"))
        db.add(
            User(
                username="admin",
                email="admin@threatlens.local",
                password_hash=hash_password(password),
                role=admin_role,
            )
        )
        db.commit()
        print("Admin user created.")


if __name__ == "__main__":
    main()
