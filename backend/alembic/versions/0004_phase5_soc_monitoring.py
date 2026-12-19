"""add phase 5 soc monitoring tables

Revision ID: 0004_phase5
Revises: 0003_phase4
Create Date: 2026-12-19

"""
from typing import Sequence, Union
from alembic import op
import sqlalchemy as sa

revision: str = "0004_phase5"
down_revision: Union[str, None] = "0003_phase4"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "local_iocs",
        sa.Column("id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("owner_user_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("indicator_type", sa.String(length=20), nullable=False),
        sa.Column("value", sa.String(length=253), nullable=False),
        sa.Column("confidence", sa.Integer(), nullable=False),
        sa.Column("source", sa.String(length=100), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["owner_user_id"], ["users.id"]),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "owner_user_id",
            "indicator_type",
            "value",
            name="uq_local_iocs_owner_type_value",
        ),
    )
    op.create_index(
        "ix_local_iocs_owner_user_id", "local_iocs", ["owner_user_id"]
    )
    op.create_index(
        "ix_local_iocs_indicator_type", "local_iocs", ["indicator_type"]
    )
    op.create_index("ix_local_iocs_value", "local_iocs", ["value"])

    op.create_table(
        "security_events",
        sa.Column("id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("owner_user_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("source", sa.String(length=80), nullable=False),
        sa.Column("event_type", sa.String(length=80), nullable=False),
        sa.Column("src_ip", sa.String(length=64), nullable=True),
        sa.Column("dst_ip", sa.String(length=64), nullable=True),
        sa.Column("username", sa.String(length=120), nullable=True),
        sa.Column("file_hash", sa.String(length=128), nullable=True),
        sa.Column("domain", sa.String(length=253), nullable=True),
        sa.Column("message", sa.Text(), nullable=False),
        sa.Column("severity", sa.String(length=20), nullable=False),
        sa.Column("timestamp", sa.DateTime(timezone=True), nullable=False),
        sa.Column("ingested_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("ioc_matches", sa.JSON(), nullable=False),
        sa.ForeignKeyConstraint(["owner_user_id"], ["users.id"]),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_security_events_owner_user_id", "security_events", ["owner_user_id"]
    )
    op.create_index(
        "ix_security_events_event_type", "security_events", ["event_type"]
    )
    op.create_index("ix_security_events_src_ip", "security_events", ["src_ip"])
    op.create_index(
        "ix_security_events_timestamp", "security_events", ["timestamp"]
    )

    op.create_table(
        "soc_alerts",
        sa.Column("id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("owner_user_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("title", sa.String(length=200), nullable=False),
        sa.Column("severity", sa.String(length=20), nullable=False),
        sa.Column("status", sa.String(length=20), nullable=False),
        sa.Column("source_ip", sa.String(length=64), nullable=True),
        sa.Column("event_count", sa.Integer(), nullable=False),
        sa.Column("reason", sa.Text(), nullable=False),
        sa.Column("event_ids", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["owner_user_id"], ["users.id"]),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_soc_alerts_owner_user_id", "soc_alerts", ["owner_user_id"]
    )
    op.create_index("ix_soc_alerts_title", "soc_alerts", ["title"])
    op.create_index("ix_soc_alerts_severity", "soc_alerts", ["severity"])
    op.create_index("ix_soc_alerts_status", "soc_alerts", ["status"])
    op.create_index("ix_soc_alerts_source_ip", "soc_alerts", ["source_ip"])
    op.create_index("ix_soc_alerts_created_at", "soc_alerts", ["created_at"])


def downgrade() -> None:
    op.drop_table("soc_alerts")
    op.drop_table("security_events")
    op.drop_table("local_iocs")
