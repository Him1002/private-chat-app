from fastapi import APIRouter, WebSocket, WebSocketDisconnect, Query, Depends
from sqlalchemy.orm import Session
from datetime import datetime, UTC
from typing import Optional
import json
import logging

logger = logging.getLogger(__name__)

from backend.db.database import get_db, SessionLocal
from backend.db.models import User, Message
from backend.core.security import verify_ws_token
from backend.services import chat_service
from backend.services import reaction_service
from backend.core.config import settings
from backend.services import call_service
from backend.services.friend_service import are_friends

router = APIRouter()

# ✅ NEW: A simple set to track the IDs of everyone currently connected
online_users = {}

# Connected sockets registry for call signaling: user_id -> list of active WebSockets
connected_sockets = {}

rooms = {}  # room_name -> list of (websocket, username)

# Active room and visibility tracking per WebSocket connection (V2 Task R7)
active_viewing_room = {}  # websocket -> room_id
socket_visibility = {}    # websocket -> bool


def is_user_actively_viewing(recipient_id: int, sender_id: int) -> bool:
    """Return True if recipient currently has an active, visible WebSocket in the DM room with sender.

    This serves as the authoritative server-side active conversation suppression check.
    """
    sockets = connected_sockets.get(recipient_id, [])
    if not sockets:
        return False

    db = SessionLocal()
    try:
        recipient = db.query(User).filter(User.id == recipient_id).first()
        sender = db.query(User).filter(User.id == sender_id).first()
        if not recipient or not sender:
            return False
        target_room = get_dm_room(recipient.username, sender.username)
    finally:
        db.close()

    for ws in sockets:
        if active_viewing_room.get(ws) == target_room and socket_visibility.get(ws, False) is True:
            return True
    return False


async def deliver_to_user(user_id: int, payload: dict) -> int:
    """Deliver a signaling payload to all connected sockets of a user.
    Safely prunes dead/closed sockets. Returns count of successfully sent messages.
    """
    sockets = connected_sockets.get(user_id, [])
    if not sockets:
        return 0

    text = json.dumps(payload)
    dead_sockets = []
    delivered = 0
    for ws in list(sockets):
        try:
            await ws.send_text(text)
            delivered += 1
        except Exception as exc:
            logger.debug("Failed sending signaling to socket for user %s: %s", user_id, exc)
            dead_sockets.append(ws)

    for dead in dead_sockets:
        if dead in sockets:
            sockets.remove(dead)
    if not sockets and user_id in connected_sockets:
        connected_sockets.pop(user_id, None)

    return delivered


async def handle_call_message(
    websocket: WebSocket,
    user: User,
    db: Session,
    data: dict,
    msg_type: str,
):
    """Handle incoming call signaling and WebRTC message events."""
    call_id = data.get("call_id")
    if not isinstance(call_id, str) or not call_id.strip():
        await websocket.send_text(json.dumps({
            "type": "error",
            "message": "Missing or invalid call_id",
        }))
        return

    call_id = call_id.strip()

    # 1. ---------------- CALL INVITE ----------------
    if msg_type == "call.invite":
        call_type = data.get("call_type")
        if call_type not in ("voice", "video"):
            await websocket.send_text(json.dumps({
                "type": "error",
                "message": "call_type must be 'voice' or 'video'",
                "call_id": call_id,
            }))
            return

        target_identifier = data.get("to_user_id") if data.get("to_user_id") is not None else data.get("to_username")
        if target_identifier is None:
            await websocket.send_text(json.dumps({
                "type": "error",
                "message": "Missing target user",
                "call_id": call_id,
            }))
            return

        target_user = None
        parsed_id = parse_integer_id(target_identifier)
        if parsed_id is not None:
            target_user = db.query(User).filter(User.id == parsed_id).first()
        if not target_user and isinstance(target_identifier, str) and target_identifier.strip():
            target_user = db.query(User).filter(User.username == target_identifier.strip()).first()

        if not target_user:
            await websocket.send_text(json.dumps({
                "type": "error",
                "message": "User does not exist",
                "call_id": call_id,
            }))
            return

        if target_user.id == user.id:
            await websocket.send_text(json.dumps({
                "type": "error",
                "message": "Cannot call yourself",
                "call_id": call_id,
            }))
            return

        if not are_friends(db, user.id, target_user.id):
            await websocket.send_text(json.dumps({
                "type": "error",
                "message": "You are not friends",
                "call_id": call_id,
            }))
            return

        if call_service.is_user_in_call(user.id):
            await websocket.send_text(json.dumps({
                "type": "error",
                "message": "You are already in an active call",
                "call_id": call_id,
            }))
            return

        target_sockets = connected_sockets.get(target_user.id, [])
        if not target_sockets:
            # Constraint 2: Rejection reasons strictly limited to: declined, busy, unavailable
            await websocket.send_text(json.dumps({
                "type": "call.reject",
                "call_id": call_id,
                "reason": "unavailable",
            }))
            return

        if call_service.is_user_in_call(target_user.id):
            # Constraint 2: Rejection reasons strictly limited to: declined, busy, unavailable
            await websocket.send_text(json.dumps({
                "type": "call.reject",
                "call_id": call_id,
                "reason": "busy",
            }))
            return

        try:
            call_service.create_call(
                caller_id=user.id,
                callee_id=target_user.id,
                call_type=call_type,
                call_id=call_id,
                caller_username=user.username,
                callee_username=target_user.username,
            )
        except ValueError as exc:
            await websocket.send_text(json.dumps({
                "type": "error",
                "message": str(exc),
                "call_id": call_id,
            }))
            return

        async def _on_timeout(expired_call: call_service.ActiveCall):
            await deliver_to_user(expired_call.caller_id, {
                "type": "call.reject",
                "call_id": expired_call.call_id,
                "reason": "unavailable",
            })
            await deliver_to_user(expired_call.callee_id, {
                "type": "call.cancel",
                "call_id": expired_call.call_id,
            })

        call_service.schedule_call_timeout(
            call_id,
            float(settings.CALL_TIMEOUT_SECONDS),
            _on_timeout,
        )

        invite_payload = {
            "type": "call.invite",
            "call_id": call_id,
            "from_user_id": user.id,
            "from_username": user.username,
            "to_user_id": target_user.id,
            "call_type": call_type,
        }
        await deliver_to_user(target_user.id, invite_payload)
        return

    # For subsequent signaling, verify call exists and user is participant
    call = call_service.get_call(call_id)
    if not call:
        await websocket.send_text(json.dumps({
            "type": "error",
            "message": "Call not found or already ended",
            "call_id": call_id,
        }))
        return

    if not call_service.is_user_participant(call, user.id):
        await websocket.send_text(json.dumps({
            "type": "error",
            "message": "Not authorized for this call",
            "call_id": call_id,
        }))
        return

    # 2. ---------------- CALL ACCEPT ----------------
    if msg_type == "call.accept":
        if user.id != call.callee_id:
            await websocket.send_text(json.dumps({
                "type": "error",
                "message": "Not authorized to accept this call",
                "call_id": call_id,
            }))
            return

        call_service.cancel_call_timeout(call_id)
        call_service.change_call_state(call_id, call_service.CallState.CONNECTING)
        await deliver_to_user(call.caller_id, {
            "type": "call.accept",
            "call_id": call_id,
        })
        return

    # 3. ---------------- CALL REJECT ----------------
    elif msg_type == "call.reject":
        raw_reason = data.get("reason", "declined")
        reason = raw_reason if raw_reason in call_service.VALID_REJECTION_REASONS else "declined"

        call_service.cancel_call_timeout(call_id)
        call_service.end_call(call_id, call_service.CallState.DECLINED)

        other_id = call_service.get_other_participant(call, user.id)
        if other_id:
            await deliver_to_user(other_id, {
                "type": "call.reject",
                "call_id": call_id,
                "reason": reason,
            })
        return

    # 4. ---------------- CALL CANCEL ----------------
    elif msg_type == "call.cancel":
        if user.id != call.caller_id:
            await websocket.send_text(json.dumps({
                "type": "error",
                "message": "Not authorized to cancel this call",
                "call_id": call_id,
            }))
            return

        call_service.cancel_call_timeout(call_id)
        call_service.end_call(call_id, call_service.CallState.ENDED)

        await deliver_to_user(call.callee_id, {
            "type": "call.cancel",
            "call_id": call_id,
        })
        return

    # 5. ---------------- CALL END ----------------
    elif msg_type == "call.end":
        call_service.cancel_call_timeout(call_id)
        call_service.end_call(call_id, call_service.CallState.ENDED)

        other_id = call_service.get_other_participant(call, user.id)
        if other_id:
            await deliver_to_user(other_id, {
                "type": "call.end",
                "call_id": call_id,
            })
        return

    # 6. ---------------- WEBRTC OFFER ----------------
    elif msg_type == "webrtc.offer":
        other_id = call_service.get_other_participant(call, user.id)
        if other_id:
            await deliver_to_user(other_id, {
                "type": "webrtc.offer",
                "call_id": call_id,
                "sdp": data.get("sdp"),
            })
        return

    # 7. ---------------- WEBRTC ANSWER ----------------
    elif msg_type == "webrtc.answer":
        other_id = call_service.get_other_participant(call, user.id)
        if other_id:
            await deliver_to_user(other_id, {
                "type": "webrtc.answer",
                "call_id": call_id,
                "sdp": data.get("sdp"),
            })
        return

    # 8. ---------------- WEBRTC ICE CANDIDATE ----------------
    elif msg_type == "webrtc.ice_candidate":
        other_id = call_service.get_other_participant(call, user.id)
        if other_id:
            await deliver_to_user(other_id, {
                "type": "webrtc.ice_candidate",
                "call_id": call_id,
                "candidate": data.get("candidate"),
            })
        return

    else:
        await websocket.send_text(json.dumps({
            "type": "error",
            "message": f"Unsupported event type: {msg_type}",
            "call_id": call_id,
        }))
        return


def get_dm_room(user1, user2):
    return f"dm_{min(user1, user2)}_{max(user1, user2)}"


def parse_integer_id(val) -> Optional[int]:
    """Validate and parse a positive integer ID, rejecting booleans, floats, negatives, and invalid types."""
    if val is None or isinstance(val, bool):
        return None
    if isinstance(val, int):
        return val if val > 0 else None
    if isinstance(val, str):
        val = val.strip()
        if val.isdigit():
            try:
                parsed = int(val)
                return parsed if parsed > 0 else None
            except ValueError:
                return None
    return None


def remove_connection_from_rooms(websocket: WebSocket):
    empty_rooms = []

    for room_id, members in list(rooms.items()):
        rooms[room_id] = [
            (conn, member) for conn, member in members if conn != websocket
        ]
        if not rooms[room_id]:
            empty_rooms.append(room_id)

    for room_id in empty_rooms:
        del rooms[room_id]

    active_viewing_room.pop(websocket, None)
    socket_visibility.pop(websocket, None)


@router.websocket("/ws")
async def websocket_endpoint(websocket: WebSocket,
                             token: Optional[str] = Query(None),
                             db: Session = Depends(get_db)
                             ):
    # Pre-accept token validation (SEC-07): Reject unauthenticated connections before accept
    if not token or not isinstance(token, str) or not token.strip():
        await websocket.close(code=1008)
        return

    try:
        user = verify_ws_token(token.strip(), db)
    except Exception as exc:
        logger.error("Unexpected error verifying WebSocket token: %s", exc, exc_info=True)
        await websocket.close(code=1011)
        return

    if not user:
        await websocket.close(code=1008)
        return

    await websocket.accept()

    # ✅ CLOCK IN: Mark as globally online
    online_users[user.id] = online_users.get(user.id, 0) + 1
    if user.id not in connected_sockets:
        connected_sockets[user.id] = []
    connected_sockets[user.id].append(websocket)
    active_viewing_room[websocket] = None
    socket_visibility[websocket] = True
    logger.info("%s connected (Online)", user.username)

    try:
        while True:
            raw = await websocket.receive_text()
            try:
                data = json.loads(raw)
                if not isinstance(data, dict):
                    raise ValueError("Payload must be a JSON object")
            except (json.JSONDecodeError, ValueError):
                await websocket.send_text(json.dumps({
                    "type": "error",
                    "message": "Invalid JSON payload",
                }))
                continue

            msg_type = data.get("type")
            if not isinstance(msg_type, str) or not msg_type.strip():
                await websocket.send_text(json.dumps({
                    "type": "error",
                    "message": "Missing or invalid event type",
                }))
                continue

            # ✅ UPDATE ACTIVITY: Keep them "Fresh" in DB while chatting
            # (updates Last Seen timestamp without waiting for disconnect)
            user.last_seen = datetime.now(UTC)
            db.commit()

            # ---------------- CALL & WEBRTC SIGNALING ----------------
            if msg_type.startswith("call.") or msg_type.startswith("webrtc."):
                await handle_call_message(websocket, user, db, data, msg_type)
                continue

            # ---------------- TYPING SIGNAL (New) ----------------
            if msg_type == "typing":
                friend_username = data.get("room")
                if not isinstance(friend_username, str) or not friend_username.strip():
                    await websocket.send_text(json.dumps({
                        "type": "error",
                        "message": "Invalid room for typing event",
                    }))
                    continue

                # Calculate room ID to find the socket
                room_id = get_dm_room(user.username, friend_username.strip())

                if room_id in rooms:
                    for conn, member in rooms[room_id]:
                        if member.id != user.id:  # Don't send to self
                            await conn.send_text(json.dumps({
                                "type": "typing",
                                "sender": user.username
                            }))
                continue  # Skip saving to DB

            # ---------------- JOIN ROOM ----------------
            if msg_type == "join":
                friend_username = data.get("room")
                if not isinstance(friend_username, str) or not friend_username.strip():
                    await websocket.send_text(json.dumps({
                        "type": "error",
                        "message": "Invalid room",
                    }))
                    continue

                include_history_raw = data.get("include_history")
                if include_history_raw is not None and not isinstance(include_history_raw, bool):
                    await websocket.send_text(json.dumps({
                        "type": "error",
                        "message": "include_history must be a boolean",
                    }))
                    continue
                include_history = True if include_history_raw is None else include_history_raw

                join_id_raw = data.get("join_id")
                join_id = None
                if join_id_raw is not None:
                    if not isinstance(join_id_raw, str) or not join_id_raw.strip() or len(join_id_raw.strip()) > 128:
                        await websocket.send_text(json.dumps({
                            "type": "error",
                            "message": "Invalid join_id",
                        }))
                        continue
                    join_id = join_id_raw.strip()

                friend_username = friend_username.strip()

                try:
                    friend = chat_service.get_chat_friend(db, user, friend_username)
                except chat_service.NotFoundError as exc:
                    message = "User does not exist" if str(exc) == "User not found" else "You are not friends"
                    await websocket.send_text(json.dumps({
                        "type": "error",
                        "message": message
                    }))
                    continue

                room_id = get_dm_room(user.username, friend.username)

                remove_connection_from_rooms(websocket)

                if room_id not in rooms:
                    rooms[room_id] = []

                rooms[room_id].append((websocket, user))
                active_viewing_room[websocket] = room_id
                socket_visibility[websocket] = True

                if include_history:
                    _, history_messages = chat_service.get_chat_messages(db, user, friend_username)

                    # Batch-load reactions for all history messages
                    history_msg_ids = [m.id for m in history_messages]
                    reactions_map = reaction_service.get_reactions_for_messages(db, history_msg_ids)

                    for message in history_messages:
                        msg_reactions = reactions_map.get(message.id, [])
                        payload = chat_service.serialize_message_for_websocket(
                            message, user, friend, reactions=msg_reactions,
                        )
                        await websocket.send_text(json.dumps(payload))
                else:
                    ack_payload = {
                        "type": "room_joined",
                        "room": friend.username,
                        "room_id": room_id,
                        "include_history": False,
                    }
                    if join_id is not None:
                        ack_payload["join_id"] = join_id
                    await websocket.send_text(json.dumps(ack_payload))

                newly_read_messages = chat_service.mark_conversation_messages_read(db, user, friend)
                if newly_read_messages:
                    message_ids = [message.id for message in newly_read_messages]
                    read_at = newly_read_messages[0].read_at
                    read_payload = {
                        "type": "messages_read",
                        "message_ids": message_ids,
                        "read_at": read_at.isoformat().replace("+00:00", "Z") if read_at else None,
                        "reader": user.username,
                    }
                    if room_id in rooms:
                        for conn, target_user in rooms[room_id]:
                            if target_user.id == friend.id:
                                await conn.send_text(json.dumps(read_payload))

            # ---------------- LEAVE ROOM ----------------
            elif msg_type == "leave":
                remove_connection_from_rooms(websocket)
                active_viewing_room[websocket] = None
                continue

            # ---------------- VISIBILITY SIGNAL (V2 Task R7) ----------------
            elif msg_type == "visibility":
                is_vis = bool(data.get("visible", True))
                socket_visibility[websocket] = is_vis
                room_name = data.get("room")
                if room_name and isinstance(room_name, str) and room_name.strip():
                    target_dm = get_dm_room(user.username, room_name.strip())
                    active_viewing_room[websocket] = target_dm if is_vis else None
                elif not is_vis:
                    active_viewing_room[websocket] = None
                continue

            # ---------------- CHAT MESSAGE ----------------
            elif msg_type == "chat":
                friend_username = data.get("room")  # Frontend says "alex"
                if not isinstance(friend_username, str) or not friend_username.strip():
                    await websocket.send_text(json.dumps({
                        "type": "error",
                        "message": "Invalid room",
                    }))
                    continue

                friend_username = friend_username.strip()
                text = data.get("text")
                if text is not None and not isinstance(text, str):
                    await websocket.send_text(json.dumps({
                        "type": "error",
                        "message": "Message text must be a string",
                    }))
                    continue

                img_url = data.get("image_url")
                if img_url is not None and not isinstance(img_url, str):
                    await websocket.send_text(json.dumps({
                        "type": "error",
                        "message": "Image URL must be a string",
                    }))
                    continue

                vid_url = data.get("video_url")
                if vid_url is not None and not isinstance(vid_url, str):
                    await websocket.send_text(json.dumps({
                        "type": "error",
                        "message": "Video URL must be a string",
                    }))
                    continue

                file_url = data.get("file_url")
                if file_url is not None and not isinstance(file_url, str):
                    await websocket.send_text(json.dumps({
                        "type": "error",
                        "message": "File URL must be a string",
                    }))
                    continue

                file_name = data.get("file_name")
                if file_name is not None and not isinstance(file_name, str):
                    await websocket.send_text(json.dumps({
                        "type": "error",
                        "message": "File name must be a string",
                    }))
                    continue

                voice_url = data.get("voice_url") or data.get("audio_url")
                if voice_url is not None and not isinstance(voice_url, str):
                    await websocket.send_text(json.dumps({
                        "type": "error",
                        "message": "Voice URL must be a string",
                    }))
                    continue

                reply_to_id = data.get("reply_to_message_id")

                try:
                    friend = chat_service.get_chat_friend(db, user, friend_username)
                except chat_service.NotFoundError:
                    continue

                room_id = get_dm_room(user.username, friend.username)

                # Parse reply_to_message_id if provided
                parsed_reply_to = None
                if reply_to_id is not None:
                    parsed_reply_to = parse_integer_id(reply_to_id)
                    if parsed_reply_to is None:
                        await websocket.send_text(json.dumps({
                            "type": "error",
                            "message": "Invalid reply_to_message_id",
                        }))
                        continue

                try:
                    new_msg = chat_service.create_message(
                        db,
                        user,
                        friend,
                        text,
                        img_url,
                        video_url=vid_url,
                        file_url=file_url,
                        file_name=file_name,
                        voice_url=voice_url,
                        reply_to_message_id=parsed_reply_to,
                    )
                except chat_service.BadRequestError as exc:
                    await websocket.send_text(json.dumps({
                        "type": "error",
                        "message": str(exc),
                    }))
                    continue

                message_payload = chat_service.serialize_message_for_websocket(new_msg, user, friend)

                sender_received = False
                recipient_received = False
                if room_id in rooms:
                    for conn, target_user in rooms[room_id]:
                        await conn.send_text(json.dumps(message_payload))
                        if target_user.id == user.id:
                            sender_received = True
                        if target_user.id == friend.id:
                            recipient_received = True

                    if recipient_received:
                        delivered_payload = {
                            "type": "message_status",
                            "message_id": new_msg.id,
                            "status": "delivered",
                        }
                        for conn, target_user in rooms[room_id]:
                            if target_user.id == user.id:
                                await conn.send_text(json.dumps(delivered_payload))

                else:
                    await websocket.send_text(json.dumps(message_payload))
                    sender_received = True

                if not sender_received:
                    await websocket.send_text(json.dumps(message_payload))

                # Trigger Web Push notification asynchronously (never blocks WebSocket delivery)
                try:
                    from backend.services.push_service import trigger_message_push
                    trigger_message_push(user.id, friend.id, new_msg.id)
                except Exception as push_err:
                    logger.debug("Failed to trigger push notification: %s", push_err)

            # ---------------- DELETE MESSAGE ----------------
            elif msg_type == "message_delete":
                raw_message_id = data.get("message_id")
                message_id = parse_integer_id(raw_message_id)
                if message_id is None:
                    await websocket.send_text(json.dumps({
                        "type": "error",
                        "message": "Invalid message id",
                    }))
                    continue

                try:
                    chat_service.delete_message(db, user, message_id)
                except chat_service.NotFoundError as exc:
                    await websocket.send_text(json.dumps({
                        "type": "error",
                        "message": str(exc),
                    }))
                    continue
                except chat_service.ForbiddenError as exc:
                    await websocket.send_text(json.dumps({
                        "type": "error",
                        "message": str(exc),
                    }))
                    continue
                except chat_service.BadRequestError as exc:
                    await websocket.send_text(json.dumps({
                        "type": "error",
                        "message": str(exc),
                    }))
                    continue

                deleted_message = db.query(chat_service.Message).filter(chat_service.Message.id == message_id).first()
                if not deleted_message:
                    await websocket.send_text(json.dumps({
                        "type": "error",
                        "message": "Message not found",
                    }))
                    continue

                friend_id = deleted_message.receiver_id if deleted_message.sender_id == user.id else deleted_message.sender_id
                friend = db.query(User).filter(User.id == friend_id).first()
                if not friend:
                    await websocket.send_text(json.dumps({
                        "type": "error",
                        "message": "User not found",
                    }))
                    continue

                room_id = get_dm_room(user.username, friend.username)
                delete_payload = chat_service.serialize_message_for_websocket(
                    deleted_message,
                    user,
                    friend,
                    event_type="message_deleted",
                )

                if room_id in rooms:
                    for conn, target_user in rooms[room_id]:
                        await conn.send_text(json.dumps(delete_payload))
                else:
                    await websocket.send_text(json.dumps(delete_payload))

            # ---------------- EDIT MESSAGE ----------------
            elif msg_type == "message_edit":
                raw_message_id = data.get("message_id")
                message_id = parse_integer_id(raw_message_id)
                if message_id is None:
                    await websocket.send_text(json.dumps({
                        "type": "error",
                        "message": "Invalid message id",
                    }))
                    continue

                text = data.get("text")
                if text is not None and not isinstance(text, str):
                    await websocket.send_text(json.dumps({
                        "type": "error",
                        "message": "Message text must be a string",
                    }))
                    continue

                try:
                    updated_message = chat_service.edit_message(db, user, message_id, text)
                except chat_service.NotFoundError as exc:
                    await websocket.send_text(json.dumps({
                        "type": "error",
                        "message": str(exc),
                    }))
                    continue
                except chat_service.ForbiddenError as exc:
                    await websocket.send_text(json.dumps({
                        "type": "error",
                        "message": str(exc),
                    }))
                    continue
                except chat_service.BadRequestError as exc:
                    await websocket.send_text(json.dumps({
                        "type": "error",
                        "message": str(exc),
                    }))
                    continue

                friend = db.query(User).filter(User.id == updated_message.receiver_id).first()
                if not friend:
                    await websocket.send_text(json.dumps({
                        "type": "error",
                        "message": "User not found",
                    }))
                    continue

                room_id = get_dm_room(user.username, friend.username)
                updated_payload = chat_service.serialize_message_for_websocket(
                    updated_message,
                    user,
                    friend,
                    event_type="message_updated",
                )

                sent_to_sender = False
                if room_id in rooms:
                    for conn, target_user in rooms[room_id]:
                        await conn.send_text(json.dumps(updated_payload))
                        if target_user.id == user.id:
                            sent_to_sender = True

                if not sent_to_sender:
                    await websocket.send_text(json.dumps(updated_payload))

            # ---------------- ADD REACTION ----------------
            elif msg_type == "reaction_add":
                raw_message_id = data.get("message_id")
                message_id = parse_integer_id(raw_message_id)
                if message_id is None:
                    await websocket.send_text(json.dumps({
                        "type": "error",
                        "message": "Invalid message id",
                    }))
                    continue

                emoji = data.get("emoji")
                if not isinstance(emoji, str) or not emoji.strip():
                    await websocket.send_text(json.dumps({
                        "type": "error",
                        "message": "Invalid emoji",
                    }))
                    continue

                try:
                    reactions = reaction_service.add_reaction(db, user, message_id, emoji)
                except reaction_service.NotFoundError as exc:
                    await websocket.send_text(json.dumps({
                        "type": "error",
                        "message": str(exc),
                    }))
                    continue
                except reaction_service.BadRequestError as exc:
                    await websocket.send_text(json.dumps({
                        "type": "error",
                        "message": str(exc),
                    }))
                    continue

                # Determine the DM room and broadcast the updated reactions
                reacted_msg = db.query(Message).filter(Message.id == message_id).first()
                if reacted_msg:
                    friend_id = reacted_msg.receiver_id if reacted_msg.sender_id == user.id else reacted_msg.sender_id
                    friend = db.query(User).filter(User.id == friend_id).first()
                    if friend:
                        room_id = get_dm_room(user.username, friend.username)
                        reaction_payload = {
                            "type": "reaction_update",
                            "message_id": message_id,
                            "reactions": reactions,
                        }
                        sent_to_sender = False
                        if room_id in rooms:
                            for conn, target_user in rooms[room_id]:
                                await conn.send_text(json.dumps(reaction_payload))
                                if target_user.id == user.id:
                                    sent_to_sender = True
                        if not sent_to_sender:
                            await websocket.send_text(json.dumps(reaction_payload))

            # ---------------- REMOVE REACTION ----------------
            elif msg_type == "reaction_remove":
                raw_message_id = data.get("message_id")
                message_id = parse_integer_id(raw_message_id)
                if message_id is None:
                    await websocket.send_text(json.dumps({
                        "type": "error",
                        "message": "Invalid message id",
                    }))
                    continue

                emoji = data.get("emoji")
                if not isinstance(emoji, str) or not emoji.strip():
                    await websocket.send_text(json.dumps({
                        "type": "error",
                        "message": "Invalid emoji",
                    }))
                    continue

                try:
                    reactions = reaction_service.remove_reaction(db, user, message_id, emoji)
                except reaction_service.NotFoundError as exc:
                    await websocket.send_text(json.dumps({
                        "type": "error",
                        "message": str(exc),
                    }))
                    continue

                # Determine the DM room and broadcast the updated reactions
                reacted_msg = db.query(Message).filter(Message.id == message_id).first()
                if reacted_msg:
                    friend_id = reacted_msg.receiver_id if reacted_msg.sender_id == user.id else reacted_msg.sender_id
                    friend = db.query(User).filter(User.id == friend_id).first()
                    if friend:
                        room_id = get_dm_room(user.username, friend.username)
                        reaction_payload = {
                            "type": "reaction_update",
                            "message_id": message_id,
                            "reactions": reactions,
                        }
                        sent_to_sender = False
                        if room_id in rooms:
                            for conn, target_user in rooms[room_id]:
                                await conn.send_text(json.dumps(reaction_payload))
                                if target_user.id == user.id:
                                    sent_to_sender = True
                        if not sent_to_sender:
                            await websocket.send_text(json.dumps(reaction_payload))

    except WebSocketDisconnect:
        pass
    except Exception as exc:
        logger.error(
            "Unexpected error in WebSocket connection for user '%s': %s",
            getattr(user, "username", "unknown"),
            exc,
            exc_info=True,
        )
        # Attempt safe database rollback so transaction state is clean
        try:
            db.rollback()
        except Exception as db_exc:
            logger.debug("Failed to rollback DB session after WebSocket error: %s", db_exc)

        # Attempt to inform the client with generic error payload if socket is still open
        try:
            await websocket.send_text(json.dumps({
                "type": "error",
                "message": "An unexpected error occurred",
            }))
        except Exception:
            pass

        # Attempt defensive close with code 1011 (Internal Error)
        try:
            await websocket.close(code=1011)
        except Exception:
            pass
    finally:
        # Remove from connected sockets registry
        if user.id in connected_sockets:
            if websocket in connected_sockets[user.id]:
                connected_sockets[user.id].remove(websocket)
            if not connected_sockets[user.id]:
                connected_sockets.pop(user.id, None)

        # Constraint 3: Disconnect cleanup must only terminate an active call when the user's FINAL connected WebSocket closes.
        if user.id not in connected_sockets or not connected_sockets[user.id]:
            ended_calls = call_service.cleanup_user_calls(user.id)
            for ended_call in ended_calls:
                other_id = call_service.get_other_participant(ended_call, user.id)
                if other_id:
                    try:
                        await deliver_to_user(other_id, {
                            "type": "call.end",
                            "call_id": ended_call.call_id,
                        })
                    except Exception:
                        pass

        # ✅ CLOCK OUT: Remove from global online list
        connection_count = online_users.get(user.id, 0)
        if connection_count <= 1:
            online_users.pop(user.id, None)
        else:
            online_users[user.id] = connection_count - 1

        remove_connection_from_rooms(websocket)

        # 2. ✅ Update Last Seen in DB
        if connection_count <= 1:
            user.last_seen = datetime.now(UTC)
            try:
                db.commit()
            except Exception as exc:
                db.rollback()
                logger.error(f"Failed to update last_seen for user {user.username} on disconnect: {exc}")
            logger.info("%s disconnected (Offline)", user.username)
        else:
            logger.info("%s disconnected one tab (%s remaining)", user.username, online_users[user.id])
