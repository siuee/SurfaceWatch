"""Add scan_runs table for full attack-surface scans

Revision ID: 0002_scan_runs
Revises: 0001_initial
Create Date: 2026-12-13 00:00:00.000000

"""
from __future__ import annotations

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "0002_scan_runs"
down_revision: Union[str, Sequence[str], None] = "0001_initial"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "scan_runs",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("target", sa.String(length=253), nullable=False),
        sa.Column("asset_id", sa.String(length=36), nullable=True),
        sa.Column("assessment_id", sa.String(length=36), nullable=True),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("started_at", sa.DateTime(timezone=True), server_default=sa.text("(CURRENT_TIMESTAMP)"), nullable=False),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("risk_score", sa.Integer(), nullable=True),
        sa.Column("grade", sa.String(length=2), nullable=True),
        sa.Column("counts", sa.JSON(), nullable=False),
        sa.Column("asset_count", sa.Integer(), nullable=False),
        sa.Column("options", sa.JSON(), nullable=False),
        sa.Column("result", sa.JSON(), nullable=True),
        sa.Column("error", sa.Text(), nullable=True),
        sa.Column("lab", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.ForeignKeyConstraint(["asset_id"], ["assets.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["assessment_id"], ["assessments.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_scan_runs_asset_id", "scan_runs", ["asset_id"], unique=False)
    op.create_index("ix_scan_runs_target_started", "scan_runs", ["target", "started_at"], unique=False)


def downgrade() -> None:
    op.drop_index("ix_scan_runs_target_started", table_name="scan_runs")
    op.drop_index("ix_scan_runs_asset_id", table_name="scan_runs")
    op.drop_table("scan_runs")
