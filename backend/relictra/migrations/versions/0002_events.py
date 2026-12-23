"""Event extraction: parser runs, issues and normalized events"""

import sqlalchemy as sa
from alembic import op

revision = "0002"
down_revision = "0001"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("evidence", sa.Column("event_count", sa.Integer))
    op.create_table(
        "parser_runs",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column(
            "evidence_id", sa.String(36), sa.ForeignKey("evidence.id"), nullable=False, index=True
        ),
        sa.Column("parser", sa.String(32), nullable=False),
        sa.Column("parser_version", sa.String(32), nullable=False),
        sa.Column("engine", sa.String(64), nullable=False),
        sa.Column("tool", sa.String(64), nullable=False),
        sa.Column("config", sa.JSON, nullable=False),
        sa.Column("status", sa.String(16), nullable=False, index=True),
        sa.Column("is_current", sa.Boolean, nullable=False),
        sa.Column("input_sha256", sa.String(64), nullable=False),
        sa.Column("output_sha256", sa.String(64)),
        sa.Column("event_count", sa.Integer, nullable=False),
        sa.Column("skipped_count", sa.Integer, nullable=False),
        sa.Column("warning_count", sa.Integer, nullable=False),
        sa.Column("error", sa.Text),
        sa.Column("started_by", sa.String(100), nullable=False),
        sa.Column("started_at", sa.DateTime, nullable=False),
        sa.Column("finished_at", sa.DateTime),
    )
    op.create_table(
        "parse_issues",
        sa.Column("run_id", sa.String(36), sa.ForeignKey("parser_runs.id"), primary_key=True),
        sa.Column("seq", sa.Integer, primary_key=True, autoincrement=False),
        sa.Column("kind", sa.String(16), nullable=False),
        sa.Column("locator", sa.Text, nullable=False),
        sa.Column("message", sa.Text, nullable=False),
    )
    op.create_table(
        "events",
        sa.Column("run_id", sa.String(36), sa.ForeignKey("parser_runs.id"), primary_key=True),
        sa.Column("seq", sa.Integer, primary_key=True, autoincrement=False),
        sa.Column("event_key", sa.String(32), nullable=False, index=True),
        sa.Column("evidence_id", sa.String(36), sa.ForeignKey("evidence.id"), nullable=False),
        sa.Column("case_id", sa.String(36), sa.ForeignKey("cases.id"), nullable=False),
        sa.Column("locator", sa.Text, nullable=False),
        sa.Column("record_id", sa.String(64)),
        sa.Column("duplicate_of", sa.Integer),
        sa.Column("event_type", sa.String(64), nullable=False),
        sa.Column("event_code", sa.Text),
        sa.Column("provider", sa.Text),
        sa.Column("channel", sa.Text),
        sa.Column("computer", sa.Text),
        sa.Column("user_name", sa.Text),
        sa.Column("user_sid", sa.Text),
        sa.Column("summary", sa.Text, nullable=False),
        sa.Column("time_raw", sa.Text),
        sa.Column("time_utc", sa.DateTime),
        sa.Column("time_precision", sa.String(8)),
        sa.Column("time_basis", sa.String(24)),
        sa.Column("time_meaning", sa.Text, nullable=False),
        sa.Column("time_note", sa.Text, nullable=False),
        sa.Column("payload", sa.JSON, nullable=False),
    )
    op.create_index("ix_events_case_time", "events", ["case_id", "time_utc"])
    op.create_index("ix_events_evidence", "events", ["evidence_id"])


def downgrade():
    raise NotImplementedError("Investigation records are never dropped by a downgrade.")
