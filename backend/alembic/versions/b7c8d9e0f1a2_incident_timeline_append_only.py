"""incident timeline append-only

Revision ID: b7c8d9e0f1a2
Revises: a1b2c3d4e5f6
"""
from alembic import op

revision = "b7c8d9e0f1a2"
down_revision = "a1b2c3d4e5f6"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        """
        CREATE OR REPLACE FUNCTION incident_timeline_block_changes() RETURNS trigger AS $$
        BEGIN
            RAISE EXCEPTION 'incident_timeline is append-only: modification blocked';
        END;
        $$ LANGUAGE plpgsql;
        """
    )
    op.execute(
        "CREATE TRIGGER incident_timeline_no_update_delete BEFORE UPDATE OR DELETE ON incident_timeline "
        "FOR EACH ROW EXECUTE FUNCTION incident_timeline_block_changes();"
    )
    op.execute(
        "CREATE TRIGGER incident_timeline_no_truncate BEFORE TRUNCATE ON incident_timeline "
        "FOR EACH STATEMENT EXECUTE FUNCTION incident_timeline_block_changes();"
    )


def downgrade() -> None:
    op.execute("DROP TRIGGER IF EXISTS incident_timeline_no_truncate ON incident_timeline;")
    op.execute("DROP TRIGGER IF EXISTS incident_timeline_no_update_delete ON incident_timeline;")
    op.execute("DROP FUNCTION IF EXISTS incident_timeline_block_changes();")
