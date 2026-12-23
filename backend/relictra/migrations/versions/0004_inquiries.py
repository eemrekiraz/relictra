"""Questions to a local model: what it was given, what it claimed and what the analyst decided"""

import sqlalchemy as sa
from alembic import op

revision = "0004"
down_revision = "0003"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "inquiries",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("case_id", sa.String(36), sa.ForeignKey("cases.id"), nullable=False, index=True),
        sa.Column("analysis_id", sa.String(36), sa.ForeignKey("analyses.id"), nullable=False),
        sa.Column("question", sa.Text, nullable=False),
        sa.Column("status", sa.String(16), nullable=False, index=True),
        sa.Column("error", sa.Text),
        sa.Column("model", sa.Text, nullable=False),
        sa.Column("model_digest", sa.String(80), nullable=False),
        sa.Column("engine", sa.Text, nullable=False),
        sa.Column("address", sa.Text, nullable=False),
        sa.Column("prompt_version", sa.String(16), nullable=False),
        sa.Column("options", sa.JSON, nullable=False),
        sa.Column("plan", sa.JSON),
        sa.Column("prompt", sa.Text),
        sa.Column("output", sa.Text),
        sa.Column("output_sha256", sa.String(64)),
        sa.Column("answerable", sa.String(8)),
        sa.Column("refused", sa.JSON, nullable=False),
        sa.Column("event_count", sa.Integer, nullable=False),
        sa.Column("given_count", sa.Integer, nullable=False),
        sa.Column("started_by", sa.String(100), nullable=False),
        sa.Column("started_at", sa.DateTime, nullable=False),
        sa.Column("finished_at", sa.DateTime),
    )
    op.create_table(
        "inquiry_events",
        sa.Column("inquiry_id", sa.String(36), sa.ForeignKey("inquiries.id"), primary_key=True),
        sa.Column("position", sa.Integer, primary_key=True, autoincrement=False),
        sa.Column("event_key", sa.String(32), nullable=False),
        sa.Column("reason", sa.String(16), nullable=False),
        sa.Column("text", sa.Text, nullable=False),
    )
    op.create_table(
        "claims",
        sa.Column("inquiry_id", sa.String(36), sa.ForeignKey("inquiries.id"), primary_key=True),
        sa.Column("seq", sa.Integer, primary_key=True, autoincrement=False),
        sa.Column("kind", sa.String(16), nullable=False),
        sa.Column("title", sa.Text, nullable=False),
        sa.Column("text", sa.Text, nullable=False),
        sa.Column("confidence", sa.String(8)),
        sa.Column("stated_confidence", sa.String(8)),
        sa.Column("notes", sa.JSON, nullable=False),
        sa.Column("review", sa.String(16)),
        sa.Column("review_note", sa.Text, nullable=False),
        sa.Column("reviewed_by", sa.String(100)),
        sa.Column("reviewed_at", sa.DateTime),
    )
    op.create_table(
        "claim_evidence",
        sa.Column("inquiry_id", sa.String(36), sa.ForeignKey("inquiries.id"), primary_key=True),
        sa.Column("claim_seq", sa.Integer, primary_key=True, autoincrement=False),
        sa.Column("position", sa.Integer, primary_key=True, autoincrement=False),
        sa.Column("stance", sa.String(8), nullable=False),
        sa.Column("label", sa.String(8), nullable=False),
        sa.Column("event_key", sa.String(32), nullable=False),
    )


def downgrade():
    raise NotImplementedError("Investigation records are never dropped by a downgrade.")
