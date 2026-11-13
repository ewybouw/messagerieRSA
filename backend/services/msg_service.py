from datetime import datetime, timezone

from sqlalchemy.orm import Session

from dao import (
    Conversation,
    ConversationMember,
    Message,
    create_conversation as dao_create_conversation,
    get_conversation_by_number,
    get_existing_user_names,
    get_messages_for_conversation as dao_get_messages_for_conversation,
    get_public_key,
    list_user_conversations as dao_list_user_conversations,
    save_message as dao_save_message,
)


class InvalidConversationError(Exception):
    """Raised when conversation creation parameters are invalid."""


class UnknownUsersError(Exception):
    """Raised when a conversation references unregistered users."""


class ConversationNotFoundError(Exception):
    """Raised when a requested conversation does not exist."""


class ConversationAccessDeniedError(Exception):
    """Raised when a user tries to access a conversation they do not belong to."""


def _to_utc(timestamp: datetime) -> datetime:
    if timestamp.tzinfo is None or timestamp.utcoffset() is None:
        return timestamp.replace(tzinfo=timezone.utc)
    return timestamp.astimezone(timezone.utc)


# Vérifie que la conversation existe et que l'utilisateur en fait partie 
def _require_conversation_member(
    db: Session, convo_number: int, member_name: str
) -> tuple[Conversation, ConversationMember]:
    conversation = get_conversation_by_number(db, convo_number)
    if conversation is None:
        raise ConversationNotFoundError(f"Conversation {convo_number} not found")

    member_record = next(
        (member for member in conversation.members if member.member_name == member_name),
        None,
    )
    if member_record is None:
        raise ConversationAccessDeniedError(
            f"User '{member_name}' is not a member of conversation {convo_number}"
        )

    return conversation, member_record


def hello() -> str:
    return "api marche :)"


def create_conversation(
    db: Session,
    initiator: str,
    receivers: list[str],
    encrypted_aes_keys: list[str],
    signature: str,
) -> Conversation:
    if initiator in receivers:
        raise InvalidConversationError("Initiator must not be listed in receivers")
    if len(set(receivers)) != len(receivers):
        raise InvalidConversationError("Receivers list must not contain duplicates")

    members = [initiator, *receivers]
    if len(encrypted_aes_keys) != len(members):
        raise InvalidConversationError(
            "encrypted_aes_keys must contain one key for the initiator followed by one key per receiver"
        )

    existing_users = get_existing_user_names(db, members)
    missing_users = [name for name in members if name not in existing_users]
    if missing_users:
        raise UnknownUsersError(
            f"Unknown registered users: {', '.join(missing_users)}"
        )

    member_keys = dict(zip(members, encrypted_aes_keys))
    return dao_create_conversation(
        db,
        initiator=initiator,
        signature=signature,
        member_keys=member_keys,
    )


def list_user_conversations(db: Session, member_name: str) -> list[dict]:
    if get_public_key(db, member_name) is None:
        raise UnknownUsersError(f"Unknown registered user: {member_name}")

    conversations = dao_list_user_conversations(db, member_name)
    return [
        {
            "convo_number": conversation.convo_number,
            "initiator": conversation.initiator,
            "members": sorted(member.member_name for member in conversation.members),
        }
        for conversation in conversations
    ]


def get_conversation_for_member(
    db: Session, convo_number: int, member_name: str
) -> dict:
    conversation, member_record = _require_conversation_member(
        db, convo_number, member_name
    )
    return {
        "convo_number": conversation.convo_number,
        "initiator": conversation.initiator,
        "members": sorted(member.member_name for member in conversation.members),
        "encrypted_aes_key": member_record.encrypted_aes_key,
        "signature": conversation.signature,
    }


def send_message(
    db: Session,
    convo_number: int,
    sender: str,
    message: str,
    timestamp: datetime,
    signature: str,
) -> Message:
    _require_conversation_member(db, convo_number, sender)
    return dao_save_message(
        db,
        convo_number=convo_number,
        sender=sender,
        message=message,
        timestamp=_to_utc(timestamp),
        signature=signature,
    )


def get_messages_for_conversation(
    db: Session,
    convo_number: int,
    member_name: str,
    after_id: int | None = None,
) -> list[dict]:
    _require_conversation_member(db, convo_number, member_name)
    messages = dao_get_messages_for_conversation(db, convo_number, after_id=after_id)
    return [
        {
            "id": message.id,
            "convo_number": message.convo_number,
            "sender": message.sender,
            "message": message.message,
            "timestamp": _to_utc(message.timestamp).isoformat(),
            "signature": message.signature,
        }
        for message in messages
    ]
