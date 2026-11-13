import os
from collections.abc import Generator
from datetime import datetime

from sqlalchemy import Column, DateTime, Integer, String, Text, UniqueConstraint, create_engine
from sqlalchemy.orm import Session, declarative_base, sessionmaker


DATABASE_URL = os.getenv(
    "DATABASE_URL",
    "mysql+pymysql://db_user:db_password@msgrsa_mysql:3306/msgrsa_db",
)

engine = create_engine(DATABASE_URL, pool_pre_ping=True)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()


class PublicKey(Base):
    __tablename__ = "pub_keys"

    name = Column(String(255), primary_key=True)
    pub_key = Column(Text, nullable=False)


class Conversation(Base):
    __tablename__ = "conversations"
    __table_args__ = (UniqueConstraint("sender", "receiver"),)

    id = Column(Integer, primary_key=True, index=True)
    sender = Column(String(255), nullable=False)
    receiver = Column(String(255), nullable=False)
    crypted_aes_key = Column(Text, nullable=False)
    sign = Column(Text, nullable=False)


class Message(Base):
    __tablename__ = "messages"

    id = Column(Integer, primary_key=True, index=True)
    sender = Column(String(255), nullable=False)
    receiver = Column(String(255), nullable=False, index=True)
    message = Column(Text, nullable=False)
    timestamp = Column(DateTime(timezone=True), nullable=False, index=True)


def get_db() -> Generator[Session, None, None]:
    db = SessionLocal()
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


def save_conversation(
    db: Session, sender: str, receiver: str, crypted_aes_key: str, sign: str
) -> Conversation:
    conversation = (
        db.query(Conversation)
        .filter_by(sender=sender, receiver=receiver)
        .one_or_none()
    )
    if conversation is None:
        conversation = Conversation(
            sender=sender,
            receiver=receiver,
            crypted_aes_key=crypted_aes_key,
            sign=sign,
        )
        db.add(conversation)
    else:
        conversation.crypted_aes_key = crypted_aes_key
        conversation.sign = sign
    db.commit()
    return conversation


def get_conversation(
    db: Session, sender: str, receiver: str
) -> Conversation | None:
    return (
        db.query(Conversation)
        .filter_by(sender=sender, receiver=receiver)
        .one_or_none()
    )


def save_message(
    db: Session, sender: str, receiver: str, message: str, timestamp: datetime
) -> Message:
    record = Message(
        sender=sender,
        receiver=receiver,
        message=message,
        timestamp=timestamp,
    )
    db.add(record)
    db.commit()
    return record


def get_messages_for_receiver(db: Session, receiver: str) -> list[Message]:
    return (
        db.query(Message)
        .filter_by(receiver=receiver)
        .order_by(Message.timestamp.asc(), Message.id.asc())
        .all()
    )
