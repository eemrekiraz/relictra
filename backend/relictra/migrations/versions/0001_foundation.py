"""Foundation: cases, evidence, integrity checks, audit chain, jobs"""

import sqlalchemy as sa
from alembic import op

revision = "0001"
down_revision = None
branch_labels = None
depends_on = None

APPEND_ONLY = ("audit_entries", "integrity_checks")


def upgrade():
    op.create_table(
        "app_settings",
        sa.Column("key", sa.String(64), primary_key=True),
        sa.Column("value", sa.Text, nullable=False),
    )
    op.create_table(
        "cases",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("number", sa.String(32), nullable=False, unique=True),
        sa.Column("title", sa.String(200), nullable=False),
        sa.Column("description", sa.Text, nullable=False),
        sa.Column("investigation_type", sa.String(100), nullable=False),
        sa.Column("evidence_source", sa.String(200), nullable=False),
        sa.Column("operating_system", sa.String(100), nullable=False),
        sa.Column("priority", sa.String(16), nullable=False),
        sa.Column("status", sa.String(16), nullable=False, index=True),
        sa.Column("timezone", sa.String(64), nullable=False),
        sa.Column("created_by", sa.String(100), nullable=False),
        sa.Column("created_at", sa.DateTime, nullable=False),
        sa.Column("updated_at", sa.DateTime, nullable=False),
    )
    op.create_table(
        "evidence",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("case_id", sa.String(36), sa.ForeignKey("cases.id"), nullable=False),
        sa.Column("label", sa.String(16), nullable=False),
        sa.Column("synthetic", sa.Boolean, nullable=False),
        sa.Column("original_filename", sa.Text, nullable=False),
        sa.Column("size", sa.BigInteger, nullable=False),
        sa.Column("sha256", sa.String(64), nullable=False, index=True),
        sa.Column("duplicate_of", sa.String(36), sa.ForeignKey("evidence.id")),
        sa.Column("format", sa.String(32), nullable=False, index=True),
        sa.Column("format_confidence", sa.String(16), nullable=False),
        sa.Column("format_note", sa.Text, nullable=False),
        sa.Column("source_description", sa.Text),
        sa.Column("source_timezone", sa.String(64)),
        sa.Column("acquired_at", sa.DateTime),
        sa.Column("acquired_at_original", sa.String(64)),
        sa.Column("acquired_by", sa.String(100)),
        sa.Column("acquisition_tool", sa.String(200)),
        sa.Column("expected_sha256", sa.String(64)),
        sa.Column("notes", sa.Text),
        sa.Column("source_path", sa.Text),
        sa.Column("source_modified_at", sa.DateTime),
        sa.Column("ingest_method", sa.String(16), nullable=False),
        sa.Column("ingest_tool", sa.String(64), nullable=False),
        sa.Column("ingested_by", sa.String(100), nullable=False),
        sa.Column("ingested_at", sa.DateTime, nullable=False),
        sa.Column("integrity_status", sa.String(16), nullable=False, index=True),
        sa.Column("last_verified_at", sa.DateTime, nullable=False),
        sa.UniqueConstraint("case_id", "label", name="uq_evidence_case_label"),
    )
    op.create_index("ix_evidence_case_sha256", "evidence", ["case_id", "sha256"])
    op.create_table(
        "integrity_checks",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column(
            "evidence_id", sa.String(36), sa.ForeignKey("evidence.id"), nullable=False, index=True
        ),
        sa.Column("kind", sa.String(16), nullable=False),
        sa.Column("result", sa.String(16), nullable=False),
        sa.Column("expected_sha256", sa.String(64), nullable=False),
        sa.Column("actual_sha256", sa.String(64)),
        sa.Column("actual_size", sa.BigInteger),
        sa.Column("error", sa.Text),
        sa.Column("tool", sa.String(64), nullable=False),
        sa.Column("performed_by", sa.String(100), nullable=False),
        sa.Column("performed_at", sa.DateTime, nullable=False),
    )
    op.create_table(
        "audit_entries",
        sa.Column("seq", sa.Integer, primary_key=True, autoincrement=False),
        sa.Column("at", sa.DateTime, nullable=False),
        sa.Column("actor", sa.String(100), nullable=False),
        sa.Column("os_account", sa.String(200), nullable=False),
        sa.Column("action", sa.String(64), nullable=False, index=True),
        sa.Column("case_id", sa.String(36), index=True),
        sa.Column("evidence_id", sa.String(36), index=True),
        sa.Column("details", sa.JSON, nullable=False),
        sa.Column("app_version", sa.String(32), nullable=False),
        sa.Column("prev_hash", sa.String(64), nullable=False),
        sa.Column("entry_hash", sa.String(64), nullable=False),
    )
    op.create_table(
        "jobs",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("kind", sa.String(32), nullable=False),
        sa.Column("status", sa.String(16), nullable=False, index=True),
        sa.Column("case_id", sa.String(36), sa.ForeignKey("cases.id"), nullable=False, index=True),
        sa.Column("evidence_id", sa.String(36), sa.ForeignKey("evidence.id")),
        sa.Column("bytes_total", sa.BigInteger, nullable=False),
        sa.Column("bytes_done", sa.BigInteger, nullable=False),
        sa.Column("params", sa.JSON, nullable=False),
        sa.Column("error", sa.Text),
        sa.Column("created_by", sa.String(100), nullable=False),
        sa.Column("created_at", sa.DateTime, nullable=False),
        sa.Column("finished_at", sa.DateTime),
    )

    postgres = op.get_bind().dialect.name == "postgresql"
    if postgres:
        op.execute(
            "CREATE FUNCTION relictra_append_only() RETURNS trigger LANGUAGE plpgsql AS "
            "$$ BEGIN RAISE EXCEPTION '% is append-only', TG_TABLE_NAME; END $$"
        )
    for table in APPEND_ONLY:
        for verb in ("update", "delete"):
            body = (
                "FOR EACH ROW EXECUTE FUNCTION relictra_append_only()"
                if postgres
                else f"BEGIN SELECT RAISE(ABORT, '{table} is append-only'); END"
            )
            op.execute(
                f"CREATE TRIGGER {table}_no_{verb} BEFORE {verb.upper()} ON {table} {body}"
            )


def downgrade():
    raise NotImplementedError("Investigation records are never dropped by a downgrade.")
