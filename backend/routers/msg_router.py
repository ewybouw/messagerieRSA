import logging
from datetime import datetime
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from dao import get_db
from services import msg_service


msg_router = APIRouter(prefix="/msg", tags=["msg"])

NonEmptyName = Annotated[str, Field(min_length=1, max_length=255)]
NonEmptyText = Annotated[str, Field(min_length=1)]


class NewConversationRequest(BaseModel):
    initiator: NonEmptyName
    receivers: list[NonEmptyName] = Field(min_length=1)
    encrypted_aes_keys: list[NonEmptyText] = Field(min_length=1)
    signature: NonEmptyText


class SendMessageRequest(BaseModel):
    sender: str = Field(min_length=1, max_length=255)
    receiver: str = Field(min_length=1, max_length=255)
    message: str
    timestamp: datetime


@msg_router.get("/hello")
def say_hello():
    try:
        return {"message": msg_service.hello()}
    except Exception as e:
        logging.error(e)
        raise HTTPException(status_code=500, detail="Internal Error")


@msg_router.post("/new")
def create_conversation(
    packet: NewConversationRequest, db: Session = Depends(get_db)
):
    try:
        conversation = msg_service.create_conversation(
            db,
            packet.initiator,
            packet.receivers,
            packet.encrypted_aes_keys,
            packet.signature,
        )
    except msg_service.InvalidConversationError as error:
        raise HTTPException(status_code=400, detail=str(error)) from error
    except msg_service.UnknownUsersError as error:
        raise HTTPException(status_code=404, detail=str(error)) from error
    return {"status": "ok", "convo_number": conversation.convo_number}


@msg_router.get("/conversations/{member_name}")
def list_user_conversations(member_name: str, db: Session = Depends(get_db)):
    try:
        conversations = msg_service.list_user_conversations(db, member_name)
    except msg_service.UnknownUsersError as error:
        raise HTTPException(status_code=404, detail=str(error)) from error
    return {"member": member_name, "conversations": conversations}


@msg_router.get("/conversation/{convo_number}/{member_name}")
def get_conversation(
    convo_number: int, member_name: str, db: Session = Depends(get_db)
):
    try:
        conversation = msg_service.get_conversation_for_member(
            db, convo_number, member_name
        )
    except msg_service.ConversationAccessDeniedError as error:
        raise HTTPException(status_code=403, detail=str(error)) from error
    if conversation is None:
        raise HTTPException(status_code=404, detail="Conversation not found")
    return conversation


@msg_router.post("/send")
def send_message(packet: SendMessageRequest, db: Session = Depends(get_db)):
    message = msg_service.send_message(
        db,
        packet.sender,
        packet.receiver,
        packet.message,
        packet.timestamp,
    )
    return {"status": "sent", "id": message.id}


@msg_router.get("/sync/{receiver_name}")
def sync_messages(receiver_name: str, db: Session = Depends(get_db)):
    return msg_service.get_messages_for_receiver(db, receiver_name)
