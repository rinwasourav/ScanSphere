"""Phase 1.1 security hardening: email verification, token revocation, org consistency FKs.

Revision ID: 0002_phase1_1_hardening
Revises: 0001_initial_schema
Create Date: 2026-12-21 21:45:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0002_phase1_1_hardening"
down_revision: str | None = "0001_initial_schema"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    # 1. Add token_version column on users with safe default preserving existing rows.
    with op.batch_alter_table("users") as batch_op:
        batch_op.add_column(
            sa.Column(
                "token_version",
                sa.Integer(),
                nullable=False,
                server_default="0",
            )
        )

    # 2. Single-use hashed email verification tokens.
    op.create_table(
        "email_verification_tokens",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("user_id", sa.String(length=36), nullable=False),
        sa.Column("token_hash", sa.String(length=64), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("used_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["user_id"],
            ["users.id"],
            name=op.f("fk_email_verification_tokens_user_id_users"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_email_verification_tokens")),
    )
    op.create_index(
        op.f("ix_email_verification_tokens_token_hash"),
        "email_verification_tokens",
        ["token_hash"],
        unique=True,
    )
    op.create_index(
        op.f("ix_email_verification_tokens_user_id"),
        "email_verification_tokens",
        ["user_id"],
        unique=False,
    )

    # 3. Revoked access-token JTIs for immediate logout invalidation.
    op.create_table(
        "revoked_access_tokens",
        sa.Column("jti", sa.String(length=36), nullable=False),
        sa.Column("user_id", sa.String(length=36), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["user_id"],
            ["users.id"],
            name=op.f("fk_revoked_access_tokens_user_id_users"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("jti", name=op.f("pk_revoked_access_tokens")),
    )
    op.create_index(
        op.f("ix_revoked_access_tokens_expires_at"),
        "revoked_access_tokens",
        ["expires_at"],
        unique=False,
    )
    op.create_index(
        op.f("ix_revoked_access_tokens_user_id"),
        "revoked_access_tokens",
        ["user_id"],
        unique=False,
    )

    # 4. Composite unique constraints & foreign keys enforcing org/project/target consistency.
    with op.batch_alter_table("projects") as batch_op:
        batch_op.create_unique_constraint("uq_projects_id_org", ["id", "organization_id"])

    with op.batch_alter_table("targets") as batch_op:
        batch_op.create_unique_constraint("uq_targets_id_org", ["id", "organization_id"])
        batch_op.create_foreign_key(
            "fk_targets_project_org_consistency",
            "projects",
            ["project_id", "organization_id"],
            ["id", "organization_id"],
            ondelete="CASCADE",
        )

    with op.batch_alter_table("authorizations") as batch_op:
        batch_op.create_foreign_key(
            "fk_authorizations_target_org_consistency",
            "targets",
            ["target_id", "organization_id"],
            ["id", "organization_id"],
            ondelete="CASCADE",
        )


def downgrade() -> None:
    with op.batch_alter_table("authorizations") as batch_op:
        batch_op.drop_constraint(
            "fk_authorizations_target_org_consistency", type_="foreignkey"
        )

    with op.batch_alter_table("targets") as batch_op:
        batch_op.drop_constraint(
            "fk_targets_project_org_consistency", type_="foreignkey"
        )
        batch_op.drop_constraint("uq_targets_id_org", type_="unique")

    with op.batch_alter_table("projects") as batch_op:
        batch_op.drop_constraint("uq_projects_id_org", type_="unique")

    op.drop_table("revoked_access_tokens")
    op.drop_table("email_verification_tokens")

    with op.batch_alter_table("users") as batch_op:
        batch_op.drop_column("token_version")
