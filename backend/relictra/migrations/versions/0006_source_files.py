"""Files that were read from inside an image or archive"""

import sqlalchemy as sa
from alembic import op

revision = "0006"
down_revision = "0005"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "source_files",
        sa.Column("run_id", sa.String(36), sa.ForeignKey("parser_runs.id"), primary_key=True),
        sa.Column("seq", sa.Integer, primary_key=True, autoincrement=False),
        sa.Column("path", sa.Text, nullable=False),
        sa.Column("size", sa.BigInteger, nullable=False),
        sa.Column("sha256", sa.String(64), nullable=False),
        sa.Column("parser", sa.String(64), nullable=False),
        sa.Column("modified", sa.Text),
        sa.Column("note", sa.Text, nullable=False),
        sa.Column("event_count", sa.Integer, nullable=False),
    )
    op.add_column("events", sa.Column("file_seq", sa.Integer))
    op.add_column(
        "parser_runs", sa.Column("file_count", sa.Integer, nullable=False, server_default="0")
    )


def downgrade():
    raise NotImplementedError("Investigation records are never dropped by a downgrade.")
