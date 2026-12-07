import base64
import binascii
import json
import os
import re
from datetime import datetime, timezone
from typing import Callable, List, Dict, Optional, Tuple, TypeVar

from sqlalchemy import func, or_, select, tuple_, union_all
from sqlalchemy.orm import Session, joinedload

from backend.core.config import settings
from backend.db.models import Message, User
from backend.services.friend_service import are_friends
from backend.services import reaction_service
from backend.services.upload_service import (
    is_video_file,
    is_document_file,
    is_voice_file,
    get_upload_metadata,
)


class NotFoundError(Exception):
    pass


class BadRequestError(Exception):
    pass


class ForbiddenError(Exception):
    pass


def _serialize_message_timestamp(timestamp: Optional[datetime]) -> Optional[str]:
    if not timestamp:
        return None
    if timestamp.tzinfo is None:
        timestamp = timestamp.replace(tzinfo=timezone.utc)
    else:
        timestamp = timestamp.astimezone(timezone.utc)
    return timestamp.isoformat().replace("+00:00", "Z")


def _get_server_file_size(media_url: Optional[str]) -> Optional[int]:
    """Derive authoritative file size in bytes from disk, or fallback to trusted metadata."""
    if not media_url:
        return None
    base = os.path.basename(media_url.split("?")[0])
    file_path = os.path.join(settings.UPLOADS_DIR, base)
    if os.path.exists(file_path) and os.path.isfile(file_path):
        try:
            return os.path.getsize(file_path)
        except OSError:
            pass
    meta = get_upload_metadata(base)
    if meta and isinstance(meta.get("size"), int):
        return meta["size"]
    return None


def _build_reply_to_info(message: Message, current_user: User, friend: User) -> Optional[dict]:
    """Build a compact reply-to dict for serialization, if the message is a reply."""
    if not message.reply_to_message_id:
        return None

    parent = message.reply_to  # ORM lazy-loaded
    if not parent:
        return {"id": message.reply_to_message_id, "sender": None, "content": "Original message unavailable"}

    parent_deleted = bool(parent.is_deleted)
    parent_sender = current_user.username if parent.sender_id == current_user.id else friend.username
    if parent_deleted:
        parent_content = "This message was deleted"
    elif parent.image_url and is_voice_file(parent.image_url):
        parent_content = "🎙️ Voice message"
    elif parent.image_url and is_document_file(parent.image_url):
        parent_content = f"📎 {parent.content}" if parent.content else "📎 File"
    elif parent.content:
        parent_content = parent.content
    elif parent.image_url:
        parent_content = "🎥 Video" if is_video_file(parent.image_url) else "📷 Photo"
    else:
        parent_content = ""

    parent_sender_display_name = current_user.display_name if parent.sender_id == current_user.id else friend.display_name
    return {
        "id": parent.id,
        "sender": parent_sender,
        "sender_display_name": parent_sender_display_name,
        "content": parent_content,
    }


def _message_to_dict(message: Message, current_user: User, friend: User, reactions: Optional[list] = None) -> dict:
    deleted_text = "This message was deleted"
    is_deleted = bool(message.is_deleted)
    media_url = message.image_url if message.image_url else None
    is_voice = is_voice_file(media_url) if media_url else False
    is_doc = is_document_file(media_url) if (media_url and not is_voice) else False
    is_vid = is_video_file(media_url) if (media_url and not is_voice and not is_doc) else False
    is_img = bool(media_url and not is_voice and not is_doc and not is_vid)

    if is_voice:
        media_type = "voice"
        voice_url = media_url if not is_deleted else None
        file_url = None
        file_name = None
        file_size = _get_server_file_size(media_url) if not is_deleted else None
        img_url = None
        video_url = None
        display_content = deleted_text if is_deleted else (message.content or "")
    elif is_doc:
        media_type = "file"
        voice_url = None
        file_url = media_url if not is_deleted else None
        file_name = (message.content or os.path.basename(media_url)) if not is_deleted else None
        file_size = _get_server_file_size(media_url) if not is_deleted else None
        img_url = None
        video_url = None
        display_content = deleted_text if is_deleted else (message.content or file_name)
    elif is_vid:
        media_type = "video"
        voice_url = None
        video_url = media_url if not is_deleted else None
        file_url = None
        file_name = None
        file_size = None
        img_url = None
        display_content = deleted_text if is_deleted else message.content
    elif is_img:
        media_type = "image"
        voice_url = None
        img_url = media_url if not is_deleted else None
        file_url = None
        file_name = None
        file_size = None
        video_url = None
        display_content = deleted_text if is_deleted else message.content
    else:
        media_type = None
        voice_url = None
        img_url = None
        video_url = None
        file_url = None
        file_name = None
        file_size = None
        display_content = deleted_text if is_deleted else message.content

    res = {
        "id": message.id,
        "sender": current_user.username if message.sender_id == current_user.id else friend.username,
        "sender_display_name": current_user.display_name if message.sender_id == current_user.id else friend.display_name,
        "receiver": friend.username if message.sender_id == current_user.id else current_user.username,
        "content": display_content,
        "image_url": img_url,
        "video_url": video_url,
        "file_url": file_url,
        "file_name": file_name,
        "file_size": file_size,
        "media_type": None if is_deleted else media_type,
        "timestamp": _serialize_message_timestamp(message.timestamp),
        "edited_at": _serialize_message_timestamp(message.edited_at),
        "status": "read" if message.is_read else "sent",
        "is_read": message.is_read,
        "read_at": _serialize_message_timestamp(message.read_at),
        "is_deleted": is_deleted,
        "deleted_at": _serialize_message_timestamp(message.deleted_at),
        "reactions": reactions if reactions is not None else [],
        "reply_to": _build_reply_to_info(message, current_user, friend),
    }
    if voice_url is not None:
        res["voice_url"] = voice_url
        res["audio_url"] = voice_url
    return res


def get_chat_friend(db: Session, current_user: User, friend_username: str) -> User:
    friend = db.query(User).filter(User.username == friend_username).first()
    if not friend:
        raise NotFoundError("User not found")

    if not are_friends(db, current_user.id, friend.id):
        raise NotFoundError("Friend not found")

    return friend


def get_chat_messages(db: Session, current_user: User, friend_username: str) -> Tuple[User, List[Message]]:
    friend = get_chat_friend(db, current_user, friend_username)

    messages = (
        db.query(Message)
        .filter(
            or_(
                (Message.sender_id == current_user.id) & (Message.receiver_id == friend.id),
                (Message.sender_id == friend.id) & (Message.receiver_id == current_user.id),
            )
        )
        .order_by(Message.timestamp.asc(), Message.id.asc())
        .all()
    )

    return friend, messages


def serialize_message_for_websocket(
    message: Message,
    current_user: User,
    friend: User,
    event_type: str = "chat",
    reactions: Optional[list] = None,
) -> Dict:
    deleted_text = "This message was deleted"
    is_deleted = bool(message.is_deleted)
    media_url = message.image_url if message.image_url else None
    is_voice = is_voice_file(media_url) if media_url else False
    is_doc = is_document_file(media_url) if (media_url and not is_voice) else False
    is_vid = is_video_file(media_url) if (media_url and not is_voice and not is_doc) else False
    is_img = bool(media_url and not is_voice and not is_doc and not is_vid)

    if is_voice:
        media_type = "voice"
        voice_url = media_url if not is_deleted else None
        file_url = None
        file_name = None
        file_size = _get_server_file_size(media_url) if not is_deleted else None
        img_url = None
        video_url = None
        display_text = deleted_text if is_deleted else (message.content or "")
    elif is_doc:
        media_type = "file"
        voice_url = None
        file_url = media_url if not is_deleted else None
        file_name = (message.content or os.path.basename(media_url)) if not is_deleted else None
        file_size = _get_server_file_size(media_url) if not is_deleted else None
        img_url = None
        video_url = None
        display_text = deleted_text if is_deleted else (message.content or file_name)
    elif is_vid:
        media_type = "video"
        voice_url = None
        video_url = media_url if not is_deleted else None
        file_url = None
        file_name = None
        file_size = None
        img_url = None
        display_text = deleted_text if is_deleted else message.content
    elif is_img:
        media_type = "image"
        voice_url = None
        img_url = media_url if not is_deleted else None
        file_url = None
        file_name = None
        file_size = None
        video_url = None
        display_text = deleted_text if is_deleted else message.content
    else:
        media_type = None
        voice_url = None
        img_url = None
        video_url = None
        file_url = None
        file_name = None
        file_size = None
        display_text = deleted_text if is_deleted else message.content

    payload = {
        "id": message.id,
        "type": event_type,
        "sender": current_user.username if message.sender_id == current_user.id else friend.username,
        "sender_display_name": current_user.display_name if message.sender_id == current_user.id else friend.display_name,
        "text": display_text,
        "image_url": img_url,
        "video_url": video_url,
        "file_url": file_url,
        "file_name": file_name,
        "file_size": file_size,
        "media_type": None if is_deleted else media_type,
        "timestamp": _serialize_message_timestamp(message.timestamp),
        "edited_at": _serialize_message_timestamp(message.edited_at),
        "status": "read" if message.is_read else "sent",
        "read_at": _serialize_message_timestamp(message.read_at),
        "is_deleted": is_deleted,
        "deleted_at": _serialize_message_timestamp(message.deleted_at),
        "reactions": reactions if reactions is not None else [],
        "reply_to": _build_reply_to_info(message, current_user, friend),
    }
    if voice_url is not None:
        payload["voice_url"] = voice_url
        payload["audio_url"] = voice_url
    return payload


def create_message(
    db: Session,
    sender: User,
    receiver: User,
    text: Optional[str] = None,
    image_url: Optional[str] = None,
    video_url: Optional[str] = None,
    file_url: Optional[str] = None,
    file_name: Optional[str] = None,
    voice_url: Optional[str] = None,
    audio_url: Optional[str] = None,
    reply_to_message_id: Optional[int] = None,
) -> Message:
    resolved_voice = voice_url or audio_url
    media_url = resolved_voice or file_url or video_url or image_url
    if not text and not media_url:
        raise BadRequestError("Message body cannot be empty")

    content_text = text
    if resolved_voice:
        base_filename = os.path.basename(resolved_voice.split("?")[0])
        file_path = os.path.join(settings.UPLOADS_DIR, base_filename)
        if not os.path.exists(file_path) or not os.path.isfile(file_path):
            raise BadRequestError("Referenced media file does not exist")
    elif file_url:
        # Validate that the referenced file exists in uploads
        base_filename = os.path.basename(file_url.split("?")[0])
        file_path = os.path.join(settings.UPLOADS_DIR, base_filename)
        if not os.path.exists(file_path) or not os.path.isfile(file_path):
            raise BadRequestError("Referenced media file does not exist")

        # Clarification 3: Resolve trusted upload metadata server-side
        meta = get_upload_metadata(base_filename)
        if meta and meta.get("original_filename"):
            content_text = meta["original_filename"]
        elif not content_text:
            content_text = file_name or base_filename

    if reply_to_message_id is not None:
        parent = db.query(Message).filter(Message.id == reply_to_message_id).first()
        if not parent:
            raise BadRequestError("Reply target message not found")
        # Verify the parent message belongs to the same conversation
        parent_pair = {parent.sender_id, parent.receiver_id}
        current_pair = {sender.id, receiver.id}
        if parent_pair != current_pair:
            raise BadRequestError("Reply target does not belong to this conversation")

    message = Message(
        sender_id=sender.id,
        receiver_id=receiver.id,
        content=content_text,
        image_url=media_url,
        timestamp=datetime.now(timezone.utc),
        reply_to_message_id=reply_to_message_id,
    )
    db.add(message)
    db.commit()
    db.refresh(message)

    return message


def get_unread_count(db: Session, current_user_id: int, friend_id: int) -> int:
    """Return the count of unread incoming messages from friend_id to current_user_id.

    Excludes the user's own sent messages and deleted messages.
    """
    return (
        db.query(Message)
        .filter(
            Message.sender_id == friend_id,
            Message.receiver_id == current_user_id,
            Message.is_read.is_(False),
            Message.is_deleted.is_(False),
        )
        .count()
    )


def list_conversations(db: Session, current_user: User) -> List[Dict]:
    """Return a list of conversations for the current user.

    Each conversation dict has the shape:
    {"username", "last_message", "last_message_time", "unread_count"}
    """
    from backend.db.models import Friend

    friendships = (
        db.query(Friend)
        .filter(Friend.user_id == current_user.id, Friend.status == "accepted")
        .all()
    )

    conversations = []
    for friendship in friendships:
        friend = db.query(User).filter(User.id == friendship.friend_id).first()
        if not friend:
            continue

        last_message = (
            db.query(Message)
            .filter(
                or_(
                    (Message.sender_id == current_user.id) & (Message.receiver_id == friend.id),
                    (Message.sender_id == friend.id) & (Message.receiver_id == current_user.id),
                )
            )
            .order_by(Message.timestamp.desc())
            .first()
        )

        last_message_text = None
        if last_message is not None:
            if last_message.is_deleted:
                last_message_text = "This message was deleted"
            elif last_message.image_url and is_voice_file(last_message.image_url):
                last_message_text = "🎙️ Voice message"
            elif last_message.image_url and is_document_file(last_message.image_url):
                last_message_text = f"📎 {last_message.content}" if last_message.content else "📎 File"
            elif last_message.content:
                last_message_text = last_message.content
            elif last_message.image_url:
                last_message_text = "🎥 Video" if is_video_file(last_message.image_url) else "📷 Photo"

        unread_count = get_unread_count(db, current_user.id, friend.id)

        conversations.append(
            {
                "username": friend.username,
                "last_message": last_message_text,
                "last_message_time": last_message.timestamp.isoformat() if last_message else None,
                "unread_count": unread_count,
            }
        )

    return conversations


def get_chat_history(db: Session, current_user: User, friend_username: str) -> List[Dict]:
    friend, messages = get_chat_messages(db, current_user, friend_username)
    message_ids = [m.id for m in messages]
    reactions_map = reaction_service.get_reactions_for_messages(db, message_ids)
    return [
        _message_to_dict(message, current_user, friend, reactions=reactions_map.get(message.id, []))
        for message in messages
    ]


DEFAULT_PAGINATION_LIMIT = 50
MAX_PAGINATION_LIMIT = 100
_CURSOR_B64_PATTERN = re.compile(r"^[A-Za-z0-9_-]+=*$")
_T = TypeVar("_T")


def _normalize_utc_naive(timestamp: datetime) -> datetime:
    """Normalize a datetime to naive UTC matching SQLite's stored DateTime representation."""
    if timestamp.tzinfo is not None:
        return timestamp.astimezone(timezone.utc).replace(tzinfo=None)
    return timestamp


def encode_pagination_cursor(timestamp: datetime, message_id: int) -> str:
    """Encode a composite (timestamp, id) cursor as unpadded URL-safe base64 JSON."""
    if isinstance(message_id, bool) or not isinstance(message_id, int) or message_id <= 0:
        raise BadRequestError("Invalid cursor message id")
    normalized_ts = _normalize_utc_naive(timestamp)
    payload = json.dumps(
        {"ts": normalized_ts.isoformat(timespec="microseconds"), "id": message_id},
        separators=(",", ":"),
    ).encode("utf-8")
    return base64.urlsafe_b64encode(payload).decode("ascii").rstrip("=")


def decode_pagination_cursor(cursor: str) -> Tuple[datetime, int]:
    """Decode and validate an opaque URL-safe base64 (timestamp, id) cursor."""
    if not isinstance(cursor, str):
        raise BadRequestError("Invalid pagination cursor")
    token = cursor.strip()
    if not token or not _CURSOR_B64_PATTERN.match(token):
        raise BadRequestError("Invalid pagination cursor")

    padded = token + ("=" * (-len(token) % 4))
    try:
        raw_bytes = base64.urlsafe_b64decode(padded.encode("ascii"))
        data = json.loads(raw_bytes.decode("utf-8"))
    except (binascii.Error, UnicodeDecodeError, json.JSONDecodeError, ValueError):
        raise BadRequestError("Invalid pagination cursor")

    if not isinstance(data, dict) or set(data.keys()) != {"ts", "id"}:
        raise BadRequestError("Invalid pagination cursor")

    raw_id = data.get("id")
    if isinstance(raw_id, bool) or not isinstance(raw_id, int) or raw_id <= 0:
        raise BadRequestError("Invalid pagination cursor")

    raw_ts = data.get("ts")
    if not isinstance(raw_ts, str):
        raise BadRequestError("Invalid pagination cursor")
    ts_str = raw_ts.strip()
    if not ts_str or ("T" not in ts_str and " " not in ts_str):
        raise BadRequestError("Invalid pagination cursor")
    if ts_str.endswith(("Z", "z")):
        ts_str = ts_str[:-1] + "+00:00"

    try:
        parsed_ts = datetime.fromisoformat(ts_str)
    except ValueError:
        raise BadRequestError("Invalid pagination cursor")

    return _normalize_utc_naive(parsed_ts), raw_id


def _with_sqlite_read_snapshot(db: Session, fn: Callable[[], _T]) -> _T:
    """Execute read queries inside a single SQLite DEFERRED snapshot when not already in a transaction."""
    sa_conn = db.connection()
    started_tx = False
    if sa_conn.dialect.name == "sqlite":
        driver_conn = getattr(sa_conn.connection, "driver_connection", None)
        if driver_conn is not None and not getattr(driver_conn, "in_transaction", True):
            sa_conn.exec_driver_sql("BEGIN DEFERRED")
            started_tx = True
    try:
        return fn()
    finally:
        if started_tx:
            sa_conn.exec_driver_sql("ROLLBACK")


def _build_timeline_union_stmt(
    user_id: int,
    friend_id: int,
    limit_plus_one: int,
    *,
    cursor: Optional[Tuple[datetime, int]] = None,
    direction: str = "desc",
):
    """Build a flat UNION ALL keyset query over (sender_id, receiver_id, timestamp, id)."""
    q_sent = select(Message.id, Message.timestamp).where(
        Message.sender_id == user_id,
        Message.receiver_id == friend_id,
    )
    q_recv = select(Message.id, Message.timestamp).where(
        Message.sender_id == friend_id,
        Message.receiver_id == user_id,
    )

    if cursor is not None:
        if direction == "desc":
            q_sent = q_sent.where(tuple_(Message.timestamp, Message.id) < cursor)
            q_recv = q_recv.where(tuple_(Message.timestamp, Message.id) < cursor)
        else:
            q_sent = q_sent.where(tuple_(Message.timestamp, Message.id) > cursor)
            q_recv = q_recv.where(tuple_(Message.timestamp, Message.id) > cursor)

    combined = union_all(q_sent, q_recv)
    if direction == "desc":
        return combined.order_by(Message.timestamp.desc(), Message.id.desc()).limit(limit_plus_one)
    return combined.order_by(Message.timestamp.asc(), Message.id.asc()).limit(limit_plus_one)


def _build_since_id_union_stmt(
    user_id: int,
    friend_id: int,
    since_id: int,
    limit_plus_one: int,
):
    """Build a flat UNION ALL insertion-ID query over (sender_id, receiver_id, id)."""
    q_sent = select(Message.id).where(
        Message.sender_id == user_id,
        Message.receiver_id == friend_id,
        Message.id > since_id,
    )
    q_recv = select(Message.id).where(
        Message.sender_id == friend_id,
        Message.receiver_id == user_id,
        Message.id > since_id,
    )
    return union_all(q_sent, q_recv).order_by(Message.id.asc()).limit(limit_plus_one)


def _fetch_sorted_orm_messages(db: Session, message_ids: List[int]) -> List[Message]:
    """Fetch ORM Message rows with eager reply_to and sort chronologically by (timestamp, id)."""
    if not message_ids:
        return []
    rows = (
        db.query(Message)
        .options(joinedload(Message.reply_to))
        .filter(Message.id.in_(message_ids))
        .all()
    )
    rows.sort(key=lambda m: (_normalize_utc_naive(m.timestamp), m.id))
    return rows


def _serialize_paginated_messages(
    db: Session,
    current_user: User,
    friend: User,
    messages: List[Message],
) -> List[Dict]:
    """Serialize a list of ORM messages with batch-loaded reactions."""
    if not messages:
        return []
    message_ids = [m.id for m in messages]
    reactions_map = reaction_service.get_reactions_for_messages(db, message_ids)
    return [
        _message_to_dict(message, current_user, friend, reactions=reactions_map.get(message.id, []))
        for message in messages
    ]


def _get_conversation_max_id(db: Session, user_id: int, friend_id: int) -> int:
    """Return the maximum Message.id across both directions of the conversation, or 0 if empty."""
    max_sent = (
        db.query(func.max(Message.id))
        .filter(Message.sender_id == user_id, Message.receiver_id == friend_id)
        .scalar()
        or 0
    )
    max_recv = (
        db.query(func.max(Message.id))
        .filter(Message.sender_id == friend_id, Message.receiver_id == user_id)
        .scalar()
        or 0
    )
    return max(int(max_sent), int(max_recv))


def get_chat_history_paginated(
    db: Session,
    current_user: User,
    friend_username: str,
    *,
    limit: int = DEFAULT_PAGINATION_LIMIT,
    before: Optional[str] = None,
    after: Optional[str] = None,
    around_id: Optional[int] = None,
    since_id: Optional[int] = None,
) -> Dict:
    """Retrieve paginated conversation history using composite (timestamp, id) cursors or since_id."""
    if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1 or limit > MAX_PAGINATION_LIMIT:
        raise BadRequestError(f"limit must be between 1 and {MAX_PAGINATION_LIMIT}")

    active_modes = sum(
        param is not None for param in (before, after, around_id, since_id)
    )
    if active_modes > 1:
        raise BadRequestError("Only one of before, after, around_id, or since_id may be provided")

    friend = get_chat_friend(db, current_user, friend_username)

    if before is not None:
        cursor = decode_pagination_cursor(before)
        stmt = _build_timeline_union_stmt(
            current_user.id,
            friend.id,
            limit + 1,
            cursor=cursor,
            direction="desc",
        )
        raw_rows = db.execute(stmt).all()
        has_more = len(raw_rows) > limit
        selected_ids = [row_id for row_id, _ in raw_rows[:limit]]
        messages = _fetch_sorted_orm_messages(db, selected_ids)
        serialized = _serialize_paginated_messages(db, current_user, friend, messages)
        next_cursor = (
            encode_pagination_cursor(messages[0].timestamp, messages[0].id)
            if has_more and messages
            else None
        )
        return {
            "messages": serialized,
            "has_more": has_more,
            "next_cursor": next_cursor,
            "has_newer": False,
            "newer_cursor": None,
            "snapshot_since_id": None,
            "next_since_id": None,
        }

    if after is not None:
        cursor = decode_pagination_cursor(after)
        stmt = _build_timeline_union_stmt(
            current_user.id,
            friend.id,
            limit + 1,
            cursor=cursor,
            direction="asc",
        )
        raw_rows = db.execute(stmt).all()
        has_newer = len(raw_rows) > limit
        selected_ids = [row_id for row_id, _ in raw_rows[:limit]]
        messages = _fetch_sorted_orm_messages(db, selected_ids)
        serialized = _serialize_paginated_messages(db, current_user, friend, messages)
        newer_cursor = (
            encode_pagination_cursor(messages[-1].timestamp, messages[-1].id)
            if has_newer and messages
            else None
        )
        return {
            "messages": serialized,
            "has_more": False,
            "next_cursor": None,
            "has_newer": has_newer,
            "newer_cursor": newer_cursor,
            "snapshot_since_id": None,
            "next_since_id": None,
        }

    if around_id is not None:
        if isinstance(around_id, bool) or not isinstance(around_id, int) or around_id <= 0:
            raise BadRequestError("Invalid around_id")

        def _load_around_snapshot():
            target = (
                db.query(Message)
                .options(joinedload(Message.reply_to))
                .filter(Message.id == around_id)
                .first()
            )
            if not target or {target.sender_id, target.receiver_id} != {current_user.id, friend.id}:
                raise NotFoundError("Message not found")

            target_cursor = (_normalize_utc_naive(target.timestamp), target.id)
            older_count = (limit - 1) // 2
            newer_count = limit - 1 - older_count

            older_stmt = _build_timeline_union_stmt(
                current_user.id,
                friend.id,
                older_count + 1,
                cursor=target_cursor,
                direction="desc",
            )
            older_raw = db.execute(older_stmt).all()
            has_more = len(older_raw) > older_count
            older_ids = [row_id for row_id, _ in older_raw[:older_count]]

            newer_stmt = _build_timeline_union_stmt(
                current_user.id,
                friend.id,
                newer_count + 1,
                cursor=target_cursor,
                direction="asc",
            )
            newer_raw = db.execute(newer_stmt).all()
            has_newer = len(newer_raw) > newer_count
            newer_ids = [row_id for row_id, _ in newer_raw[:newer_count]]

            selected_ids = older_ids + [target.id] + newer_ids
            messages = _fetch_sorted_orm_messages(db, selected_ids)
            serialized = _serialize_paginated_messages(db, current_user, friend, messages)
            return messages, serialized, has_more, has_newer

        messages, serialized, has_more, has_newer = _with_sqlite_read_snapshot(db, _load_around_snapshot)
        next_cursor = (
            encode_pagination_cursor(messages[0].timestamp, messages[0].id)
            if has_more and messages
            else None
        )
        newer_cursor = (
            encode_pagination_cursor(messages[-1].timestamp, messages[-1].id)
            if has_newer and messages
            else None
        )
        return {
            "messages": serialized,
            "has_more": has_more,
            "next_cursor": next_cursor,
            "has_newer": has_newer,
            "newer_cursor": newer_cursor,
            "snapshot_since_id": None,
            "next_since_id": None,
        }

    if since_id is not None:
        if isinstance(since_id, bool) or not isinstance(since_id, int) or since_id < 0:
            raise BadRequestError("Invalid since_id")

        def _load_since_id_snapshot():
            stmt = _build_since_id_union_stmt(
                current_user.id,
                friend.id,
                since_id,
                limit + 1,
            )
            raw_ids = [row_id for (row_id,) in db.execute(stmt).all()]
            has_newer = len(raw_ids) > limit
            selected_ids = raw_ids[:limit]
            next_since_id = max(selected_ids) if selected_ids else None
            messages = _fetch_sorted_orm_messages(db, selected_ids)
            serialized = _serialize_paginated_messages(db, current_user, friend, messages)
            return serialized, has_newer, next_since_id

        serialized, has_newer, next_since_id = _with_sqlite_read_snapshot(db, _load_since_id_snapshot)
        return {
            "messages": serialized,
            "has_more": False,
            "next_cursor": None,
            "has_newer": has_newer,
            "newer_cursor": None,
            "snapshot_since_id": None,
            "next_since_id": next_since_id,
        }

    # Initial mode: latest `limit` messages + consistent snapshot_since_id
    def _load_initial_snapshot():
        snapshot_since_id = _get_conversation_max_id(db, current_user.id, friend.id)
        stmt = _build_timeline_union_stmt(
            current_user.id,
            friend.id,
            limit + 1,
            cursor=None,
            direction="desc",
        )
        raw_rows = db.execute(stmt).all()
        has_more = len(raw_rows) > limit
        selected_ids = [row_id for row_id, _ in raw_rows[:limit]]
        messages = _fetch_sorted_orm_messages(db, selected_ids)
        serialized = _serialize_paginated_messages(db, current_user, friend, messages)
        return messages, serialized, has_more, snapshot_since_id

    messages, serialized, has_more, snapshot_since_id = _with_sqlite_read_snapshot(db, _load_initial_snapshot)
    next_cursor = (
        encode_pagination_cursor(messages[0].timestamp, messages[0].id)
        if has_more and messages
        else None
    )
    return {
        "messages": serialized,
        "has_more": has_more,
        "next_cursor": next_cursor,
        "has_newer": False,
        "newer_cursor": None,
        "snapshot_since_id": snapshot_since_id,
        "next_since_id": None,
    }


def send_message(
    db: Session,
    current_user: User,
    friend_username: str,
    text: Optional[str] = None,
    image_url: Optional[str] = None,
    video_url: Optional[str] = None,
    file_url: Optional[str] = None,
    file_name: Optional[str] = None,
    voice_url: Optional[str] = None,
    audio_url: Optional[str] = None,
    reply_to_message_id: Optional[int] = None,
) -> Dict:
    friend = get_chat_friend(db, current_user, friend_username)
    message = create_message(
        db,
        current_user,
        friend,
        text,
        image_url=image_url,
        video_url=video_url,
        file_url=file_url,
        file_name=file_name,
        voice_url=voice_url,
        audio_url=audio_url,
        reply_to_message_id=reply_to_message_id,
    )

    return _message_to_dict(message, current_user, friend)


def search_conversation_messages(
    db: Session,
    current_user: User,
    friend_username: str,
    query: str,
) -> List[Dict]:
    friend = get_chat_friend(db, current_user, friend_username)
    search_text = (query or "").strip()
    if not search_text:
        return []

    matching_messages = (
        db.query(Message)
        .filter(
            or_(
                (Message.sender_id == current_user.id) & (Message.receiver_id == friend.id),
                (Message.sender_id == friend.id) & (Message.receiver_id == current_user.id),
            ),
            Message.is_deleted.is_(False),
            Message.content.isnot(None),
            Message.content.ilike(f"%{search_text}%"),
        )
        .order_by(Message.timestamp.asc())
        .all()
    )

    return [_message_to_dict(message, current_user, friend) for message in matching_messages]


def _get_message_for_user(db: Session, current_user: User, message_id: int) -> Message:
    message = db.query(Message).filter(Message.id == message_id).first()
    if not message:
        raise NotFoundError("Message not found")

    if message.sender_id != current_user.id and message.receiver_id != current_user.id:
        raise NotFoundError("Message not found")

    return message


def serialize_message_for_api(db: Session, current_user: User, message: Message) -> Dict:
    counterpart_id = message.receiver_id if message.sender_id == current_user.id else message.sender_id
    friend = db.query(User).filter(User.id == counterpart_id).first()
    if not friend:
        raise NotFoundError("User not found")
    return _message_to_dict(message, current_user, friend)


def edit_message(db: Session, current_user: User, message_id: int, text: Optional[str]) -> Message:
    message = _get_message_for_user(db, current_user, message_id)

    if message.sender_id != current_user.id:
        raise ForbiddenError("You can only edit your own messages")

    if message.is_deleted:
        raise BadRequestError("Deleted messages cannot be edited")

    existing_text = (message.content or "").strip()
    if message.image_url and not existing_text:
        raise BadRequestError("Image-only messages cannot be edited")

    next_text = (text or "").strip()
    if not next_text:
        raise BadRequestError("Message text cannot be empty")

    message.content = next_text
    message.edited_at = datetime.now(timezone.utc)
    db.commit()
    db.refresh(message)

    return message


def mark_conversation_messages_read(db: Session, current_user: User, friend: User) -> List[Message]:
    unread_messages = (
        db.query(Message.id)
        .filter(
            Message.sender_id == friend.id,
            Message.receiver_id == current_user.id,
            Message.is_read.is_(False),
        )
        .all()
    )
    message_ids = [message_id for (message_id,) in unread_messages]
    if not message_ids:
        return []

    read_at = datetime.now(timezone.utc)
    (
        db.query(Message)
        .filter(Message.id.in_(message_ids))
        .update(
            {
                Message.is_read: True,
                Message.read_at: read_at,
            },
            synchronize_session=False,
        )
    )
    db.commit()

    return db.query(Message).filter(Message.id.in_(message_ids)).all()


def mark_messages_read(db: Session, current_user: User, message_id: int) -> Dict:
    message = db.query(Message).filter(Message.id == message_id).first()
    if not message:
        raise NotFoundError("Message not found")

    if message.receiver_id != current_user.id:
        raise NotFoundError("Message not found")

    if not message.is_read:
        message.is_read = True
        message.read_at = datetime.now(timezone.utc)
        db.commit()
        db.refresh(message)

    return {
        "msg": "Message marked as read",
        "id": message.id,
        "is_read": message.is_read,
        "read_at": _serialize_message_timestamp(message.read_at),
        "status": "read" if message.is_read else "sent",
    }


def delete_message(db: Session, current_user: User, message_id: int) -> Dict:
    message = db.query(Message).filter(Message.id == message_id).first()
    if not message:
        raise NotFoundError("Message not found")

    if message.sender_id != current_user.id and message.receiver_id != current_user.id:
        raise NotFoundError("Message not found")

    if message.sender_id != current_user.id:
        raise ForbiddenError("You can only delete your own messages")

    if message.is_deleted:
        raise BadRequestError("Message already deleted")

    message.is_deleted = True
    message.deleted_at = datetime.now(timezone.utc)
    db.commit()
    db.refresh(message)

    return {
        "msg": "Message deleted",
        "message_id": message.id,
        "sender_id": message.sender_id,
        "receiver_id": message.receiver_id,
        "is_deleted": message.is_deleted,
        "deleted_at": _serialize_message_timestamp(message.deleted_at),
    }
