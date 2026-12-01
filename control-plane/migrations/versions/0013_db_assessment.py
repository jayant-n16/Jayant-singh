"""database discovery and assessment runs (AWS and Azure, read-only)

Revision ID: 0013
Revises: 0012
Create Date: 2026-11-30 22:00:00

"""
from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = '0013'
down_revision: str | Sequence[str] | None = '0012'
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table('db_assessment_runs',
    sa.Column('id', sa.String(length=36), nullable=False),
    sa.Column('triggered_by', sa.String(length=256), nullable=False),
    sa.Column('started_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('finished_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('databases_found', sa.Integer(), nullable=False),
    sa.Column('findings_high', sa.Integer(), nullable=False),
    sa.Column('findings_medium', sa.Integer(), nullable=False),
    sa.Column('source_errors_json', sa.Text(), nullable=False),
    sa.PrimaryKeyConstraint('id')
    )
    op.create_index(op.f('ix_db_assessment_runs_started_at'), 'db_assessment_runs', ['started_at'], unique=False)
    op.create_table('db_assessment_assets',
    sa.Column('id', sa.String(length=36), nullable=False),
    sa.Column('run_id', sa.String(length=36), nullable=False),
    sa.Column('cloud', sa.String(length=8), nullable=False),
    sa.Column('scope', sa.String(length=256), nullable=False),
    sa.Column('region', sa.String(length=64), nullable=False),
    sa.Column('kind', sa.String(length=64), nullable=False),
    sa.Column('resource_id', sa.String(length=1024), nullable=False),
    sa.Column('name', sa.String(length=512), nullable=False),
    sa.Column('engine', sa.String(length=64), nullable=False),
    sa.Column('max_severity', sa.String(length=8), nullable=False),
    sa.Column('asset_json', sa.Text(), nullable=False),
    sa.Column('findings_json', sa.Text(), nullable=False),
    sa.PrimaryKeyConstraint('id')
    )
    op.create_index(op.f('ix_db_assessment_assets_run_id'), 'db_assessment_assets', ['run_id'], unique=False)
    op.create_index(op.f('ix_db_assessment_assets_cloud'), 'db_assessment_assets', ['cloud'], unique=False)
    op.create_index(op.f('ix_db_assessment_assets_max_severity'), 'db_assessment_assets', ['max_severity'],
                    unique=False)


def downgrade() -> None:
    op.drop_index(op.f('ix_db_assessment_assets_max_severity'), table_name='db_assessment_assets')
    op.drop_index(op.f('ix_db_assessment_assets_cloud'), table_name='db_assessment_assets')
    op.drop_index(op.f('ix_db_assessment_assets_run_id'), table_name='db_assessment_assets')
    op.drop_table('db_assessment_assets')
    op.drop_index(op.f('ix_db_assessment_runs_started_at'), table_name='db_assessment_runs')
    op.drop_table('db_assessment_runs')
