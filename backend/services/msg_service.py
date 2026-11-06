from datetime import datetime, timezone

from sqlalchemy.orm import Session

from dao import (
    get_conversation as dao_get_conversation,
    get_messages_for_receiver as dao_get_messages_for_receiver,
    save_conversation,
    save_message as dao_save_message,
)


def hello() -> str:
    return "api marche :)"


def create_conversation(
    db: Session, sender: str, receiver: str, crypted_aes_key: str, sign: str
):
    return save_conversation(db, sender, receiver, crypted_aes_key, sign)


def get_conversation(db: Session, sender: str, receiver: str) -> dict[str, str] | None:
    conversation = dao_get_conversation(db, sender, receiver)
    if conversation is None:
        return None
    return {
        "sender": conversation.sender,
        "receiver": conversation.receiver,
        "crypted_aes_key": conversation.crypted_aes_key,
        "sign": conversation.sign,
    }


def send_message(
    db: Session, sender: str, receiver: str, message: str, timestamp: datetime
):
    if timestamp.tzinfo is None or timestamp.utcoffset() is None:
        timestamp = timestamp.replace(tzinfo=timezone.utc)
    else:
        timestamp = timestamp.astimezone(timezone.utc)
    return dao_save_message(db, sender, receiver, message, timestamp)


def get_messages_for_receiver(db: Session, receiver: str) -> list[dict[str, str]]:
    messages = dao_get_messages_for_receiver(db, receiver)
    result = []
    for message in messages:
        timestamp = message.timestamp
        if timestamp.tzinfo is None or timestamp.utcoffset() is None:
            timestamp = timestamp.replace(tzinfo=timezone.utc)
        else:
            timestamp = timestamp.astimezone(timezone.utc)
        result.append(
            {
                "sender": message.sender,
                "receiver": message.receiver,
                "message": message.message,
                "timestamp": timestamp.isoformat(),
            }
        )
    return result
