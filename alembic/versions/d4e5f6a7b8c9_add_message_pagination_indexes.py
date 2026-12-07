"""add message pagination indexes

Revision ID: d4e5f6a7b8c9
Revises: c3d4e5f6a7b8
Create Date: 2026-12-06 17:48:00.000000

"""
from typing import Sequence, Union

from alembic import op


# revision identifiers, used by Alembic.
revision: str = 'd4e5f6a7b8c9'
down_revision: Union[str, Sequence[str], None] = 'c3d4e5f6a7b8'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Add composite indexes on messages for cursor pagination and since_id catch-up."""
    op.create_index(
        'ix_messages_sender_receiver_ts_id',
        'messages',
        ['sender_id', 'receiver_id', 'timestamp', 'id'],
        unique=False,
    )
    op.create_index(
        'ix_messages_sender_receiver_id',
        'messages',
        ['sender_id', 'receiver_id', 'id'],
        unique=False,
    )


def downgrade() -> None:
    """Remove composite pagination indexes from messages."""
    op.drop_index('ix_messages_sender_receiver_id', table_name='messages')
    op.drop_index('ix_messages_sender_receiver_ts_id', table_name='messages')
