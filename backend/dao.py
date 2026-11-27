from collections.abc import Generator
from datetime import datetime, timezone

from sqlalchemy import (
    Column,
    DateTime,
    ForeignKey,
    Integer,
    String,
    Text,
    UniqueConstraint,
    create_engine,
)
from sqlalchemy.engine import Engine, URL
from sqlalchemy.orm import Session, declarative_base, joinedload, relationship, sessionmaker


engine: Engine | None = None
SessionLocal: sessionmaker[Session] | None = None
Base = declarative_base()


def configure_database(database_url: URL) -> Engine:
    global SessionLocal, engine

    database_engine = create_engine(database_url, pool_pre_ping=True)
    engine = database_engine
    SessionLocal = sessionmaker(
        autocommit=False,
        autoflush=False,
        bind=database_engine,
    )
    return database_engine


class PublicKey(Base):
    __tablename__ = "pub_keys"

    name = Column(String(255), primary_key=True)
    pub_key = Column(Text, nullable=False)


class Conversation(Base):
    __tablename__ = "conversations"

    convo_number = Column(Integer, primary_key=True, autoincrement=True, index=True)
    initiator = Column(String(255), ForeignKey("pub_keys.name"), nullable=False)
    signature = Column(Text, nullable=False)
    created_at = Column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
    )

    members = relationship(
        "ConversationMember",
        back_populates="conversation",
        cascade="all, delete-orphan",
    )


class ConversationMember(Base):
    __tablename__ = "conversation_members"
    __table_args__ = (UniqueConstraint("convo_number", "member_name"),)

    id = Column(Integer, primary_key=True, index=True)
    convo_number = Column(
        Integer,
        ForeignKey("conversations.convo_number", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    member_name = Column(
        String(255),
        ForeignKey("pub_keys.name"),
        nullable=False,
        index=True,
    )
    encrypted_aes_key = Column(Text, nullable=False)

    conversation = relationship("Conversation", back_populates="members")


class Message(Base):
    __tablename__ = "messages"

    id = Column(Integer, primary_key=True, index=True)
    convo_number = Column(
        Integer,
        ForeignKey("conversations.convo_number", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    sender = Column(String(255), ForeignKey("pub_keys.name"), nullable=False)
    message = Column(Text, nullable=False)
    timestamp = Column(DateTime(timezone=True), nullable=False, index=True)
    signature = Column(Text, nullable=False)


def get_db() -> Generator[Session, None, None]:
    session_factory = SessionLocal
    if session_factory is None:
        raise RuntimeError("The database has not been configured")

    db = session_factory()
    try:
        yield db
    finally:
        db.close()


def register_public_key(db: Session, name: str, pub_key: str) -> PublicKey:
    key = db.get(PublicKey, name)
    if key is None:
        key = PublicKey(name=name, pub_key=pub_key)
        db.add(key)
    else:
        key.pub_key = pub_key
    db.commit()
    return key


def get_public_key(db: Session, name: str) -> PublicKey | None:
    return db.get(PublicKey, name)


def list_public_keys(db: Session) -> list[PublicKey]:
    return db.query(PublicKey).order_by(PublicKey.name.asc()).all()


def get_existing_user_names(db: Session, names: list[str]) -> set[str]:
    if not names:
        return set()
    rows = db.query(PublicKey.name).filter(PublicKey.name.in_(names)).all()
    return {row[0] for row in rows}


def create_conversation(
    db: Session,
    initiator: str,
    signature: str,
    member_keys: dict[str, str],
) -> Conversation:
    conversation = Conversation(initiator=initiator, signature=signature)
    db.add(conversation)
    db.flush()

    for member_name, encrypted_aes_key in member_keys.items():
        db.add(
            ConversationMember(
                convo_number=conversation.convo_number,
                member_name=member_name,
                encrypted_aes_key=encrypted_aes_key,
            )
        )

    db.commit()
    db.refresh(conversation)
    return conversation


def get_conversation_by_number(
    db: Session, convo_number: int
) -> Conversation | None:
    return db.get(Conversation, convo_number)


def get_conversation_member(
    db: Session, convo_number: int, member_name: str
) -> ConversationMember | None:
    return (
        db.query(ConversationMember)
        .filter_by(convo_number=convo_number, member_name=member_name)
        .one_or_none()
    )


def list_user_conversations(db: Session, member_name: str) -> list[Conversation]:
    return (
        db.query(Conversation)
        .join(ConversationMember)
        .filter(ConversationMember.member_name == member_name)
        .options(joinedload(Conversation.members))
        .order_by(Conversation.convo_number.asc())
        .all()
    )


def save_message(
    db: Session,
    convo_number: int,
    sender: str,
    message: str,
    timestamp: datetime,
    signature: str,
) -> Message:
    record = Message(
        convo_number=convo_number,
        sender=sender,
        message=message,
        timestamp=timestamp,
        signature=signature,
    )
    db.add(record)
    db.commit()
    db.refresh(record)
    return record


def get_messages_for_conversation(
    db: Session,
    convo_number: int,
    after_id: int | None = None,
) -> list[Message]:
    query = db.query(Message).filter(Message.convo_number == convo_number)
    if after_id is not None:
        query = query.filter(Message.id > after_id)
    return query.order_by(Message.timestamp.asc(), Message.id.asc()).all()
