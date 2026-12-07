from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel
from sqlalchemy.orm import Session

from backend.core.security import get_current_user
from backend.db.database import get_db
from backend.db.models import User
from backend.services import chat_service
from backend.services import reaction_service

router = APIRouter()


class MessageCreate(BaseModel):
    text: Optional[str] = None
    image_url: Optional[str] = None
    video_url: Optional[str] = None
    file_url: Optional[str] = None
    file_name: Optional[str] = None
    voice_url: Optional[str] = None
    audio_url: Optional[str] = None
    reply_to_message_id: Optional[int] = None


class MessageUpdate(BaseModel):
    text: str


class ReactionCreate(BaseModel):
    emoji: str


@router.get("/chats")
@router.get("/conversations")
@router.get("/chat/list")
@router.get("/conversation/list")
def list_conversations(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    try:
        return chat_service.list_conversations(db, current_user)
    except chat_service.NotFoundError as e:
        raise HTTPException(status_code=404, detail=str(e))


@router.get("/chat/history/{friend_username}")
@router.get("/messages/{friend_username}")
@router.get("/chat/{friend_username}")
def get_chat_history(
    friend_username: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    try:
        return chat_service.get_chat_history(db, current_user, friend_username)
    except chat_service.NotFoundError as e:
        raise HTTPException(status_code=404, detail=str(e))


@router.get("/chat/history/{friend_username}/paginated")
def get_chat_history_paginated(
    friend_username: str,
    limit: int = Query(chat_service.DEFAULT_PAGINATION_LIMIT, ge=1, le=chat_service.MAX_PAGINATION_LIMIT),
    before: Optional[str] = Query(None),
    after: Optional[str] = Query(None),
    around_id: Optional[int] = Query(None, gt=0),
    since_id: Optional[int] = Query(None, ge=0),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    try:
        return chat_service.get_chat_history_paginated(
            db,
            current_user,
            friend_username,
            limit=limit,
            before=before,
            after=after,
            around_id=around_id,
            since_id=since_id,
        )
    except chat_service.NotFoundError as e:
        raise HTTPException(status_code=404, detail=str(e))
    except chat_service.BadRequestError as e:
        raise HTTPException(status_code=400, detail=str(e))


@router.post("/messages/{friend_username}")
@router.post("/chat/send/{friend_username}")
@router.post("/message/{friend_username}")
async def send_message(
    friend_username: str,
    data: MessageCreate,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    try:
        res = chat_service.send_message(
            db,
            current_user,
            friend_username,
            data.text,
            data.image_url,
            video_url=data.video_url,
            file_url=data.file_url,
            file_name=data.file_name,
            voice_url=data.voice_url or data.audio_url,
            reply_to_message_id=data.reply_to_message_id,
        )
        try:
            from backend.services.push_service import trigger_message_push
            friend = db.query(User).filter(User.username == friend_username).first()
            if friend and res.get("id"):
                trigger_message_push(current_user.id, friend.id, res["id"])
        except Exception:
            pass
        return res
    except chat_service.NotFoundError as e:
        raise HTTPException(status_code=404, detail=str(e))
    except chat_service.BadRequestError as e:
        raise HTTPException(status_code=400, detail=str(e))


@router.get("/chat/{friend_username}/search")
def search_conversation_messages(
    friend_username: str,
    query: str = "",
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    try:
        return chat_service.search_conversation_messages(db, current_user, friend_username, query)
    except chat_service.NotFoundError as e:
        raise HTTPException(status_code=404, detail=str(e))


@router.post("/messages/{message_id}/read")
@router.post("/chat/messages/{message_id}/read")
def mark_messages_read(
    message_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    try:
        return chat_service.mark_messages_read(db, current_user, message_id)
    except chat_service.NotFoundError as e:
        raise HTTPException(status_code=404, detail=str(e))


@router.delete("/messages/{message_id}")
@router.delete("/chat/messages/{message_id}")
def delete_message(
    message_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    try:
        return chat_service.delete_message(db, current_user, message_id)
    except chat_service.NotFoundError as e:
        raise HTTPException(status_code=404, detail=str(e))
    except chat_service.ForbiddenError as e:
        raise HTTPException(status_code=403, detail=str(e))
    except chat_service.BadRequestError as e:
        raise HTTPException(status_code=400, detail=str(e))


@router.patch("/messages/{message_id}")
@router.patch("/chat/messages/{message_id}")
def edit_message(
    message_id: int,
    data: MessageUpdate,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    try:
        message = chat_service.edit_message(db, current_user, message_id, data.text)
        return chat_service.serialize_message_for_api(db, current_user, message)
    except chat_service.NotFoundError as e:
        raise HTTPException(status_code=404, detail=str(e))
    except chat_service.ForbiddenError as e:
        raise HTTPException(status_code=403, detail=str(e))
    except chat_service.BadRequestError as e:
        raise HTTPException(status_code=400, detail=str(e))


@router.post("/messages/{message_id}/reactions")
def add_reaction(
    message_id: int,
    data: ReactionCreate,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    try:
        return reaction_service.add_reaction(db, current_user, message_id, data.emoji)
    except reaction_service.NotFoundError as e:
        raise HTTPException(status_code=404, detail=str(e))
    except reaction_service.BadRequestError as e:
        raise HTTPException(status_code=400, detail=str(e))


@router.delete("/messages/{message_id}/reactions/{emoji}")
def remove_reaction(
    message_id: int,
    emoji: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    try:
        return reaction_service.remove_reaction(db, current_user, message_id, emoji)
    except reaction_service.NotFoundError as e:
        raise HTTPException(status_code=404, detail=str(e))