"""comptes créés par le RSSI

Revision ID: 0003
Revises: 0002

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = '0003'
down_revision: Union[str, Sequence[str], None] = '0002'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        'comptes',
        sa.Column('id', sa.Integer(), nullable=False),
        sa.Column('identifiant', sa.String(length=30), nullable=False),
        sa.Column('role', sa.String(length=16), nullable=False),
        sa.Column('mot_de_passe', sa.String(length=200), nullable=False),
        sa.Column('actif', sa.Boolean(), nullable=False),
        sa.Column('cree_le', sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('identifiant'),
    )


def downgrade() -> None:
    op.drop_table('comptes')
