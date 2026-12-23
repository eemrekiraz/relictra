"""Counts over all records, and a second look at each statement"""

import sqlalchemy as sa
from alembic import op

revision = "0007"
down_revision = "0006"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column(
        "inquiries", sa.Column("counted", sa.JSON, nullable=False, server_default="[]")
    )
    op.add_column(
        "inquiries", sa.Column("second_look", sa.JSON, nullable=False, server_default="[]")
    )


def downgrade():
    raise NotImplementedError("Investigation records are never dropped by a downgrade.")
