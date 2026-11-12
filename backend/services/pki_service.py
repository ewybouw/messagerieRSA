import base64
import json
import os
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey
from sqlalchemy.orm import Session

from dao import get_public_key, register_public_key


_signing_key: RSAPrivateKey | None = None


def _env_value(env_path: Path, name: str) -> str | None:
    if not env_path.exists():
        return None

    for line in env_path.read_text(encoding="utf-8").splitlines():
        key, separator, value = line.partition("=")
        if separator and key.strip() == name:
            return value.strip().strip("\"'")
    return None


def _write_generated_key(env_path: Path, key: RSAPrivateKey) -> None:
    private_key = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    public_key = key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    env_path.parent.mkdir(parents=True, exist_ok=True)
    existing_content = env_path.read_text(encoding="utf-8") if env_path.exists() else ""
    with env_path.open("a", encoding="utf-8") as env_file:
        if existing_content and not existing_content.endswith("\n"):
            env_file.write("\n")
        env_file.write(f"SERVER_PRIVATE_KEY={base64.b64encode(private_key).decode('ascii')}\n")
        env_file.write(f"SERVER_PUBLIC_KEY={base64.b64encode(public_key).decode('ascii')}\n")


def initialize_signing_key() -> None:
    global _signing_key

    env_path = Path(
        os.environ.get(
            "SERVER_ENV_FILE",
            str(Path(__file__).resolve().parents[1] / ".env"),
        )
    )
    encoded_private_key = os.environ.get("SERVER_PRIVATE_KEY") or _env_value(
        env_path, "SERVER_PRIVATE_KEY"
    )

    if encoded_private_key is None:
        _signing_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        _write_generated_key(env_path, _signing_key)
        return

    private_key_bytes = base64.b64decode(encoded_private_key, validate=True)
    loaded_key = serialization.load_pem_private_key(private_key_bytes, password=None)
    if not isinstance(loaded_key, rsa.RSAPrivateKey):
        raise ValueError("SERVER_PRIVATE_KEY must contain an RSA private key")
    _signing_key = loaded_key


def register_key(db: Session, name: str, pub_key: str) -> None:
    register_public_key(db, name, pub_key)


def get_signed_key(db: Session, name: str) -> dict[str, str] | None:
    key = get_public_key(db, name)
    if key is None:
        return None

    if _signing_key is None:
        raise RuntimeError("The server signing key has not been initialized")

    message = json.dumps(
        {"name": key.name, "pub_key": key.pub_key},
        sort_keys=True,
        separators=(",", ":"),
    )
    signature = _signing_key.sign(
        message.encode("utf-8"),
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH,
        ),
        hashes.SHA256(),
    )
    server_public_key = _signing_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return {
        "name": key.name,
        "pub_key": key.pub_key,
        "message": message,
        "signature": base64.b64encode(signature).decode("ascii"),
        "server_public_key": server_public_key.decode("ascii"),
    }
