"""report anchors (blockchain)

Revision ID: 0002
Revises: 0001

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = '0002'
down_revision: Union[str, Sequence[str], None] = '0001'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        'report_anchors',
        sa.Column('audit_id', sa.Integer(), nullable=False),
        sa.Column('numero', sa.Integer(), nullable=False),
        sa.Column('empreinte', sa.String(length=66), nullable=False),
        sa.Column('transaction', sa.String(length=66), nullable=True),
        sa.Column('bloc', sa.Integer(), nullable=True),
        sa.ForeignKeyConstraint(['audit_id'], ['audit_runs.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('audit_id'),
        sa.UniqueConstraint('numero'),
    )


def downgrade() -> None:
    op.drop_table('report_anchors')
