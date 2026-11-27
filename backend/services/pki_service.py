import base64
import json
import os
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey
from sqlalchemy.engine import URL
from sqlalchemy.orm import Session

from dao import get_public_key, list_public_keys, register_public_key


_signing_key: RSAPrivateKey | None = None

_VAULT_KV_MOUNT = "secret"
_VAULT_SIGNING_KEY_PATH = "messagerie/server-signing-key"
_VAULT_DATABASE_PATH = "messagerie/database"


class _VaultSecretNotFound(Exception):
    """Raised when the configured Vault KV path has no secret yet."""


def _env_value(env_path: Path, name: str) -> str | None:
    if not env_path.exists():
        return None

    for line in env_path.read_text(encoding="utf-8").splitlines():
        key, separator, value = line.partition("=")
        if separator and key.strip() == name:
            return value.strip().strip("\"'")
    return None


def _remove_legacy_private_key(env_path: Path) -> None:
    if not env_path.exists():
        return

    lines = env_path.read_text(encoding="utf-8").splitlines(keepends=True)
    remaining_lines = [
        line
        for line in lines
        if line.partition("=")[0].strip() != "SERVER_PRIVATE_KEY"
    ]
    if len(remaining_lines) != len(lines):
        env_path.write_text("".join(remaining_lines), encoding="utf-8")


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


def _vault_request(
    vault_addr: str,
    path: str,
    method: str,
    *,
    token: str | None = None,
    payload: dict | None = None,
) -> dict:
    headers = {"Content-Type": "application/json"}
    if token:
        headers["X-Vault-Token"] = token
    body = None if payload is None else json.dumps(payload).encode("utf-8")
    request = Request(
        f"{vault_addr.rstrip('/')}/v1/{path.lstrip('/')}",
        data=body,
        headers=headers,
        method=method,
    )

    try:
        with urlopen(request, timeout=10) as response:
            response_body = response.read()
    except HTTPError as error:
        if error.code == 404 and method == "GET":
            raise _VaultSecretNotFound from error
        raise RuntimeError(
            f"Vault request {method} {path} failed with HTTP {error.code}"
        ) from error
    except URLError as error:
        raise RuntimeError(f"Could not reach Vault at {vault_addr}: {error.reason}") from error

    return {} if not response_body else json.loads(response_body.decode("utf-8"))


def _load_private_key(encoded_private_key: str) -> RSAPrivateKey:
    private_key_bytes = base64.b64decode(encoded_private_key, validate=True)
    loaded_key = serialization.load_pem_private_key(private_key_bytes, password=None)
    if not isinstance(loaded_key, rsa.RSAPrivateKey):
        raise ValueError("SERVER_PRIVATE_KEY must contain an RSA private key")
    return loaded_key


def _encode_private_key(key: RSAPrivateKey) -> str:
    private_key = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    return base64.b64encode(private_key).decode("ascii")


def _vault_app_role_token(vault_addr: str, role_id: str, secret_id: str) -> str:
    auth_response = _vault_request(
        vault_addr,
        "auth/approle/login",
        "POST",
        payload={"role_id": role_id, "secret_id": secret_id},
    )
    auth_data = auth_response.get("auth")
    token = auth_data.get("client_token") if isinstance(auth_data, dict) else None
    if not isinstance(token, str) or not token:
        raise RuntimeError("Vault AppRole login did not return a client token")
    return token


def _read_vault_secret(vault_addr: str, token: str, path: str) -> dict:
    response = _vault_request(
        vault_addr,
        f"{_VAULT_KV_MOUNT}/data/{path}",
        "GET",
        token=token,
    )
    data = response.get("data")
    secret = data.get("data") if isinstance(data, dict) else None
    if not isinstance(secret, dict):
        raise RuntimeError(f"Vault secret at {_VAULT_KV_MOUNT}/{path} is malformed")
    return secret


def load_database_url() -> URL:
    vault_addr = os.environ.get("VAULT_ADDR")
    role_id = os.environ.get("VAULT_ROLE_ID")
    secret_id = os.environ.get("VAULT_SECRET_ID")
    if not all((vault_addr, role_id, secret_id)):
        raise ValueError(
            "VAULT_ADDR, VAULT_ROLE_ID, and VAULT_SECRET_ID must all be configured"
        )

    token = _vault_app_role_token(vault_addr, role_id, secret_id)
    try:
        secret = _read_vault_secret(vault_addr, token, _VAULT_DATABASE_PATH)
    except _VaultSecretNotFound as error:
        raise RuntimeError(
            f"Vault database secret is missing at "
            f"{_VAULT_KV_MOUNT}/{_VAULT_DATABASE_PATH}"
        ) from error

    database_name = secret.get("database_name")
    username = secret.get("username")
    password = secret.get("password")
    if (
        not isinstance(database_name, str)
        or not database_name
        or not isinstance(username, str)
        or not username
        or not isinstance(password, str)
        or not password
    ):
        raise RuntimeError(
            f"Vault database secret at "
            f"{_VAULT_KV_MOUNT}/{_VAULT_DATABASE_PATH} is incomplete"
        )

    return URL.create(
        drivername="mysql+pymysql",
        username=username,
        password=password,
        host="mysql",
        port=3306,
        database=database_name,
    )


def _initialize_vault_signing_key(
    env_path: Path,
    vault_addr: str,
    role_id: str,
    secret_id: str,
) -> RSAPrivateKey:
    token = _vault_app_role_token(vault_addr, role_id, secret_id)
    secret_path = f"{_VAULT_KV_MOUNT}/data/{_VAULT_SIGNING_KEY_PATH}"
    try:
        secret = _read_vault_secret(vault_addr, token, _VAULT_SIGNING_KEY_PATH)
    except _VaultSecretNotFound:
        encoded_private_key = os.environ.get("SERVER_PRIVATE_KEY") or _env_value(
            env_path, "SERVER_PRIVATE_KEY"
        )
        if encoded_private_key:
            signing_key = _load_private_key(encoded_private_key)
            encoded_private_key = _encode_private_key(signing_key)
        else:
            signing_key = rsa.generate_private_key(
                public_exponent=65537,
                key_size=2048,
            )
            encoded_private_key = _encode_private_key(signing_key)

        _vault_request(
            vault_addr,
            secret_path,
            "POST",
            token=token,
            payload={"data": {"server_private_key": encoded_private_key}},
        )
    else:
        encoded_private_key = secret.get("server_private_key")
        if not isinstance(encoded_private_key, str) or not encoded_private_key:
            raise RuntimeError(
                "Vault secret is missing server_private_key at "
                f"{_VAULT_KV_MOUNT}/{_VAULT_SIGNING_KEY_PATH}"
            )
        signing_key = _load_private_key(encoded_private_key)

    _remove_legacy_private_key(env_path)
    return signing_key


def initialize_signing_key() -> None:
    global _signing_key

    env_path = Path(
        os.environ.get(
            "SERVER_ENV_FILE",
            str(Path(__file__).resolve().parents[1] / ".env"),
        )
    )
    vault_addr = os.environ.get("VAULT_ADDR")
    role_id = os.environ.get("VAULT_ROLE_ID")
    secret_id = os.environ.get("VAULT_SECRET_ID")
    if vault_addr or role_id or secret_id:
        if not all((vault_addr, role_id, secret_id)):
            raise ValueError(
                "VAULT_ADDR, VAULT_ROLE_ID, and VAULT_SECRET_ID must all be configured"
            )
        _signing_key = _initialize_vault_signing_key(
            env_path,
            vault_addr,
            role_id,
            secret_id,
        )
        return

    encoded_private_key = os.environ.get("SERVER_PRIVATE_KEY") or _env_value(
        env_path, "SERVER_PRIVATE_KEY"
    )

    if encoded_private_key is None:
        _signing_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        _write_generated_key(env_path, _signing_key)
        return

    _signing_key = _load_private_key(encoded_private_key)


class InvalidPublicKeyError(Exception):
    """Raised when a submitted public key is not a valid >=2048-bit RSA PEM key."""


def _validate_rsa_public_key(pub_key_pem: str) -> None:
    try:
        loaded_key = serialization.load_pem_public_key(pub_key_pem.encode("utf-8"))
    except (ValueError, TypeError, UnsupportedAlgorithm) as error:
        raise InvalidPublicKeyError("Invalid PEM public key") from error

    if not isinstance(loaded_key, rsa.RSAPublicKey):
        raise InvalidPublicKeyError("Public key must be an RSA key")

    if loaded_key.key_size < 2048:
        raise InvalidPublicKeyError("RSA public key must be at least 2048 bits")


def register_key(db: Session, name: str, pub_key: str) -> None:
    _validate_rsa_public_key(pub_key)
    register_public_key(db, name, pub_key)


def list_users(db: Session) -> list[str]:
    return [record.name for record in list_public_keys(db)]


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
