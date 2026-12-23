"""Events marked by the analyst, and the reports that were made"""

import sqlalchemy as sa
from alembic import op

revision = "0005"
down_revision = "0004"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "event_marks",
        sa.Column("case_id", sa.String(36), sa.ForeignKey("cases.id"), primary_key=True),
        sa.Column("event_key", sa.String(32), primary_key=True),
        sa.Column("summary", sa.Text, nullable=False),
        sa.Column("note", sa.Text, nullable=False),
        sa.Column("marked_by", sa.String(100), nullable=False),
        sa.Column("marked_at", sa.DateTime, nullable=False),
    )
    op.create_table(
        "reports",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("case_id", sa.String(36), sa.ForeignKey("cases.id"), nullable=False, index=True),
        sa.Column("number", sa.String(48), nullable=False, unique=True),
        sa.Column("title", sa.String(200), nullable=False),
        sa.Column("options", sa.JSON, nullable=False),
        sa.Column("status", sa.String(16), nullable=False, index=True),
        sa.Column("error", sa.Text),
        sa.Column("tool", sa.String(64), nullable=False),
        sa.Column("finding_count", sa.Integer, nullable=False),
        sa.Column("html_sha256", sa.String(64)),
        sa.Column("html_size", sa.BigInteger),
        sa.Column("pdf_sha256", sa.String(64)),
        sa.Column("pdf_size", sa.BigInteger),
        sa.Column("pdf_note", sa.Text, nullable=False),
        sa.Column("created_by", sa.String(100), nullable=False),
        sa.Column("created_at", sa.DateTime, nullable=False),
        sa.Column("finished_at", sa.DateTime),
    )


def downgrade():
    raise NotImplementedError("Investigation records are never dropped by a downgrade.")
