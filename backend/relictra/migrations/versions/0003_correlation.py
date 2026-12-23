"""Correlation: analyses, entities, relations, connections and the events they cite"""

import sqlalchemy as sa
from alembic import op

revision = "0003"
down_revision = "0002"
branch_labels = None
depends_on = None


def _numbered(name: str, *columns: sa.Column):
    op.create_table(
        name,
        sa.Column("analysis_id", sa.String(36), sa.ForeignKey("analyses.id"), primary_key=True),
        sa.Column("seq", sa.Integer, primary_key=True, autoincrement=False),
        *columns,
        sa.Column("event_count", sa.Integer, nullable=False),
        sa.Column("first_at", sa.DateTime),
        sa.Column("last_at", sa.DateTime),
    )


def upgrade():
    op.create_table(
        "analyses",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("case_id", sa.String(36), sa.ForeignKey("cases.id"), nullable=False, index=True),
        sa.Column("rules_version", sa.String(16), nullable=False),
        sa.Column("tool", sa.String(64), nullable=False),
        sa.Column("status", sa.String(16), nullable=False, index=True),
        sa.Column("is_current", sa.Boolean, nullable=False),
        sa.Column("inputs", sa.JSON, nullable=False),
        sa.Column("output_sha256", sa.String(64)),
        sa.Column("event_count", sa.Integer, nullable=False),
        sa.Column("entity_count", sa.Integer, nullable=False),
        sa.Column("relation_count", sa.Integer, nullable=False),
        sa.Column("connection_count", sa.Integer, nullable=False),
        sa.Column("error", sa.Text),
        sa.Column("started_by", sa.String(100), nullable=False),
        sa.Column("started_at", sa.DateTime, nullable=False),
        sa.Column("finished_at", sa.DateTime),
    )
    _numbered(
        "entities",
        sa.Column("kind", sa.String(16), nullable=False),
        sa.Column("name", sa.Text, nullable=False),
        sa.Column("identifier", sa.Text),
        sa.Column("built_in", sa.Boolean, nullable=False),
        sa.Column("names", sa.JSON, nullable=False),
    )
    _numbered(
        "relations",
        sa.Column("source", sa.Integer, nullable=False),
        sa.Column("verb", sa.String(64), nullable=False),
        sa.Column("target", sa.Integer, nullable=False),
    )
    _numbered(
        "connections",
        sa.Column("rule", sa.String(32), nullable=False),
        sa.Column("basis", sa.String(16), nullable=False),
        sa.Column("title", sa.Text, nullable=False),
        sa.Column("explanation", sa.Text, nullable=False),
    )
    op.create_table(
        "citations",
        sa.Column("analysis_id", sa.String(36), sa.ForeignKey("analyses.id"), primary_key=True),
        sa.Column("owner", sa.String(12), primary_key=True),
        sa.Column("owner_seq", sa.Integer, primary_key=True, autoincrement=False),
        sa.Column("position", sa.Integer, primary_key=True, autoincrement=False),
        sa.Column("event_key", sa.String(32), nullable=False),
        sa.Column("role", sa.Text, nullable=False),
    )


def downgrade():
    raise NotImplementedError("Investigation records are never dropped by a downgrade.")
