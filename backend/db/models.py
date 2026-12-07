from sqlalchemy import Column, Integer, String, ForeignKey, DateTime, Boolean, UniqueConstraint, Index
from backend.db.database import Base
from sqlalchemy.orm import relationship, backref
from datetime import datetime, UTC

class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    username = Column(String, unique=True, index=True, nullable=False)
    password_hash = Column(String, nullable=False)
    last_seen = Column(DateTime, default=datetime.now(UTC))
    # Profile fields
    display_name = Column(String, nullable=True)
    about = Column(String, nullable=True)
    profile_picture = Column(String, nullable=True)

class Friend(Base):
    __tablename__ = "friends"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id"))
    friend_id = Column(Integer, ForeignKey("users.id"))
    status = Column(String, default="pending")

# ✅ NEW: Table to store chat history
class Message(Base):
    __tablename__ = "messages"

    id = Column(Integer, primary_key=True, index=True)
    sender_id = Column(Integer, ForeignKey("users.id"))
    receiver_id = Column(Integer, ForeignKey("users.id"))
    content = Column(String)
    image_url = Column(String, nullable=True)
    timestamp = Column(DateTime, default=datetime.now(UTC))

    # Message state for future features (backwards compatible defaults/nullable)
    is_read = Column(Boolean, default=False, nullable=False)
    read_at = Column(DateTime, nullable=True)

    edited_at = Column(DateTime, nullable=True)

    is_deleted = Column(Boolean, default=False, nullable=False)
    deleted_at = Column(DateTime, nullable=True)

    # Self-referencing optional FK for replies; nullable and doesn't affect existing rows
    reply_to_message_id = Column(Integer, ForeignKey("messages.id", ondelete="SET NULL"), nullable=True)

    # ORM relationship to access the parent message and replies collection.
    # remote_side ensures SQLAlchemy understands this is a self-referential relationship.
    reply_to = relationship("Message", remote_side=[id], backref="replies", uselist=False)

    # ORM relationship to access reactions on this message.
    reactions = relationship("MessageReaction", back_populates="message", cascade="all, delete-orphan")

    __table_args__ = (
        Index("ix_messages_sender_receiver_ts_id", "sender_id", "receiver_id", "timestamp", "id"),
        Index("ix_messages_sender_receiver_id", "sender_id", "receiver_id", "id"),
    )


class MessageReaction(Base):
    __tablename__ = "message_reactions"

    id = Column(Integer, primary_key=True, index=True)
    message_id = Column(Integer, ForeignKey("messages.id"), nullable=False, index=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    emoji = Column(String, nullable=False)
    created_at = Column(DateTime, default=datetime.now(UTC))

    __table_args__ = (
        UniqueConstraint("message_id", "user_id", "emoji", name="uq_reaction_per_user"),
    )

    message = relationship("Message", back_populates="reactions")
    user = relationship("User")


class PushSubscription(Base):
    __tablename__ = "push_subscriptions"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), unique=True, nullable=False, index=True)
    endpoint = Column(String, nullable=False)
    p256dh = Column(String, nullable=False)
    auth = Column(String, nullable=False)
    created_at = Column(DateTime, default=datetime.now(UTC))
    updated_at = Column(DateTime, default=datetime.now(UTC), onupdate=datetime.now(UTC))

    user = relationship("User", backref=backref("push_subscription", uselist=False, cascade="all, delete-orphan"))
