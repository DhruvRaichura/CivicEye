"""add phase 4 intelligence tables and finding metadata columns

Revision ID: 0003_phase4
Revises: 0002_phase3
Create Date: 2026-12-19

"""
from typing import Sequence, Union
from alembic import op
import sqlalchemy as sa

revision: str = "0003_phase4"
down_revision: Union[str, None] = "0002_phase3"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column(
        "findings",
        sa.Column("cve_ids", sa.JSON(), nullable=False, server_default="[]"),
    )
    op.add_column(
        "findings",
        sa.Column("cwe_ids", sa.JSON(), nullable=False, server_default="[]"),
    )
    op.add_column(
        "findings",
        sa.Column(
            "asset_criticality",
            sa.String(length=20),
            nullable=False,
            server_default="normal",
        ),
    )
    op.add_column(
        "findings",
        sa.Column(
            "internet_exposed",
            sa.Boolean(),
            nullable=False,
            server_default=sa.false(),
        ),
    )

    op.create_table(
        "finding_identities",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("owner_user_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("fingerprint", sa.String(length=64), nullable=False),
        sa.Column("canonical_finding_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("algorithm_version", sa.String(length=20), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["canonical_finding_id"], ["findings.id"]),
        sa.ForeignKeyConstraint(["owner_user_id"], ["users.id"]),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "owner_user_id", "fingerprint", name="uq_identity_owner_fingerprint"
        ),
    )
    op.create_index(
        "ix_finding_identities_owner_user_id",
        "finding_identities",
        ["owner_user_id"],
    )
    op.create_index(
        "ix_finding_identities_fingerprint",
        "finding_identities",
        ["fingerprint"],
    )

    op.create_table(
        "finding_occurrences",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("owner_user_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("finding_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("scan_job_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("scanner_alert_id", sa.String(length=128), nullable=False),
        sa.Column("evidence_ref", sa.Text(), nullable=False),
        sa.Column("observed_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["finding_id"], ["findings.id"]),
        sa.ForeignKeyConstraint(["owner_user_id"], ["users.id"]),
        sa.ForeignKeyConstraint(["scan_job_id"], ["scan_jobs.id"]),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "owner_user_id",
            "finding_id",
            "scan_job_id",
            "scanner_alert_id",
            name="uq_occurrence_scan_alert",
        ),
    )
    op.create_index(
        "ix_finding_occurrences_owner_user_id",
        "finding_occurrences",
        ["owner_user_id"],
    )
    op.create_index(
        "ix_finding_occurrences_finding_id",
        "finding_occurrences",
        ["finding_id"],
    )
    op.create_index(
        "ix_finding_occurrences_scan_job_id",
        "finding_occurrences",
        ["scan_job_id"],
    )

    op.create_table(
        "cve_records",
        sa.Column("cve_id", sa.String(length=32), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("cvss_score", sa.Float(), nullable=True),
        sa.Column("cvss_severity", sa.String(length=20), nullable=False),
        sa.Column("published", sa.String(length=40), nullable=True),
        sa.Column("last_modified", sa.String(length=40), nullable=True),
        sa.Column("references", sa.JSON(), nullable=False),
        sa.Column("weaknesses", sa.JSON(), nullable=False),
        sa.Column("known_exploited", sa.Boolean(), nullable=False),
        sa.Column("fetched_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("cve_id"),
    )

    op.create_table(
        "triage_runs",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("owner_user_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("finding_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("fingerprint", sa.String(length=64), nullable=False),
        sa.Column("risk_score", sa.Integer(), nullable=False),
        sa.Column("priority", sa.String(length=20), nullable=False),
        sa.Column("reasons", sa.JSON(), nullable=False),
        sa.Column("summary", sa.Text(), nullable=False),
        sa.Column("recommendations", sa.JSON(), nullable=False),
        sa.Column("references", sa.JSON(), nullable=False),
        sa.Column("model_version", sa.String(length=64), nullable=False),
        sa.Column("prompt_version", sa.String(length=64), nullable=False),
        sa.Column("analyst_review_status", sa.String(length=30), nullable=False),
        sa.Column("advisory_only", sa.Boolean(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["finding_id"], ["findings.id"]),
        sa.ForeignKeyConstraint(["owner_user_id"], ["users.id"]),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_triage_runs_owner_user_id", "triage_runs", ["owner_user_id"]
    )
    op.create_index("ix_triage_runs_finding_id", "triage_runs", ["finding_id"])
    op.create_index("ix_triage_runs_fingerprint", "triage_runs", ["fingerprint"])
    op.create_index(
        "ix_triage_owner_finding_created",
        "triage_runs",
        ["owner_user_id", "finding_id", "created_at"],
    )


def downgrade() -> None:
    op.drop_table("triage_runs")
    op.drop_table("cve_records")
    op.drop_table("finding_occurrences")
    op.drop_table("finding_identities")
    op.drop_column("findings", "internet_exposed")
    op.drop_column("findings", "asset_criticality")
    op.drop_column("findings", "cwe_ids")
    op.drop_column("findings", "cve_ids")
