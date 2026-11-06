import logging
from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from dao import get_db
from services import msg_service


msg_router = APIRouter(prefix="/msg", tags=["msg"])


class NewConversationRequest(BaseModel):
    sender: str = Field(min_length=1, max_length=255)
    receiver: str = Field(min_length=1, max_length=255)
    crypted_aes_key: str = Field(min_length=1)
    sign: str = Field(min_length=1)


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
    msg_service.create_conversation(
        db,
        packet.sender,
        packet.receiver,
        packet.crypted_aes_key,
        packet.sign,
    )
    return {"status": "ok"}


@msg_router.get("/conversation/{sender}/{receiver}")
def get_conversation(sender: str, receiver: str, db: Session = Depends(get_db)):
    conversation = msg_service.get_conversation(db, sender, receiver)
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
