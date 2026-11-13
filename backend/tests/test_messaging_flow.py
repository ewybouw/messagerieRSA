import argparse
import base64
import json
import os
import secrets
import sys
import urllib.error
import urllib.request
import uuid
from datetime import datetime, timedelta, timezone
from urllib.parse import quote, urljoin

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa


def request_json(base_url: str, path: str, payload: dict | None = None):
    url = urljoin(f"{base_url.rstrip('/')}/", path.lstrip("/"))
    data = None if payload is None else json.dumps(payload).encode("utf-8")
    request = urllib.request.Request(
        url,
        data=data,
        headers={"Content-Type": "application/json"},
        method="GET" if payload is None else "POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            return json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as error:
        detail = error.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"{request.method} {url} failed ({error.code}): {detail}") from error
    except urllib.error.URLError as error:
        raise RuntimeError(f"Could not reach API at {url}: {error.reason}") from error


def create_client_key_pair(key_size: int = 2048) -> tuple[rsa.RSAPrivateKey, str]:
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=key_size)
    public_key = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return private_key, public_key.decode("ascii")


def verify_signed_key(result: dict, expected_name: str, expected_key: str):
    assert result["name"] == expected_name
    assert result["pub_key"] == expected_key
    assert json.loads(result["message"]) == {
        "name": expected_name,
        "pub_key": expected_key,
    }

    server_public_key = serialization.load_pem_public_key(
        result["server_public_key"].encode("ascii")
    )
    server_public_key.verify(
        base64.b64decode(result["signature"], validate=True),
        result["message"].encode("utf-8"),
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH,
        ),
        hashes.SHA256(),
    )
    return serialization.load_pem_public_key(expected_key.encode("ascii"))


def canonical_conversation_payload(
    sender: str, receiver: str, encrypted_aes_key: str
) -> bytes:
    return json.dumps(
        {
            "sender": sender,
            "receiver": receiver,
            "crypted_aes_key": encrypted_aes_key,
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def message_associated_data(sender: str, receiver: str) -> bytes:
    return json.dumps(
        {"sender": sender, "receiver": receiver},
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def encrypt_message(aes_key: bytes, sender: str, receiver: str, plaintext: str) -> str:
    nonce = secrets.token_bytes(12)
    ciphertext = AESGCM(aes_key).encrypt(
        nonce,
        plaintext.encode("utf-8"),
        message_associated_data(sender, receiver),
    )
    return base64.b64encode(nonce + ciphertext).decode("ascii")


def decrypt_message(aes_key: bytes, message: dict) -> str:
    encrypted = base64.b64decode(message["message"], validate=True)
    nonce, ciphertext = encrypted[:12], encrypted[12:]
    plaintext = AESGCM(aes_key).decrypt(
        nonce,
        ciphertext,
        message_associated_data(message["sender"], message["receiver"]),
    )
    return plaintext.decode("utf-8")


def run_test(base_url: str) -> None:
    _, weak_rsa_key_pem = create_client_key_pair(key_size=1024)
    for invalid_key in ("not-a-valid-pem-key", weak_rsa_key_pem):
        try:
            request_json(
                base_url,
                "/pki/register",
                {"name": "InvalidKeyUser", "pub_key": invalid_key},
            )
            raise AssertionError("Expected /pki/register to reject invalid RSA public key")
        except RuntimeError as error:
            assert "(400)" in str(error), str(error)
    print("Verified invalid and <2048-bit RSA public keys are rejected with 400.")

    alice_private_key, alice_public_key_pem = create_client_key_pair()
    bob_private_key, bob_public_key_pem = create_client_key_pair()

    for name, public_key in (
        ("Alice", alice_public_key_pem),
        ("Bob", bob_public_key_pem),
    ):
        registration = request_json(
            base_url,
            "/pki/register",
            {"name": name, "pub_key": public_key},
        )
        assert registration == {"name": name}, registration

        signed_key = request_json(base_url, f"/pki/key/{quote(name, safe='')}")
        verify_signed_key(signed_key, name, public_key)
        print(f"Registered {name} and verified the signed public key.")

    bob_signed_key = request_json(base_url, "/pki/key/Bob")
    bob_public_key = verify_signed_key(bob_signed_key, "Bob", bob_public_key_pem)
    aes_key = secrets.token_bytes(32)
    encrypted_aes_key = bob_public_key.encrypt(
        aes_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )
    encrypted_aes_key_b64 = base64.b64encode(encrypted_aes_key).decode("ascii")
    conversation_payload = canonical_conversation_payload(
        "Alice", "Bob", encrypted_aes_key_b64
    )
    alice_signature = alice_private_key.sign(
        conversation_payload,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH,
        ),
        hashes.SHA256(),
    )
    alice_signature_b64 = base64.b64encode(alice_signature).decode("ascii")

    conversation = request_json(
        base_url,
        "/msg/new",
        {
            "sender": "Alice",
            "receiver": "Bob",
            "crypted_aes_key": encrypted_aes_key_b64,
            "sign": alice_signature_b64,
        },
    )
    assert conversation == {"status": "ok"}, conversation

    delivered_conversation = request_json(
        base_url, "/msg/conversation/Alice/Bob"
    )
    assert delivered_conversation["sender"] == "Alice"
    assert delivered_conversation["receiver"] == "Bob"
    assert delivered_conversation["crypted_aes_key"] == encrypted_aes_key_b64

    delivered_payload = canonical_conversation_payload(
        delivered_conversation["sender"],
        delivered_conversation["receiver"],
        delivered_conversation["crypted_aes_key"],
    )
    alice_signed_key = request_json(
        base_url,
        f"/pki/key/{quote(delivered_conversation['sender'], safe='')}",
    )
    alice_public_key = verify_signed_key(
        alice_signed_key, "Alice", alice_public_key_pem
    )
    alice_public_key.verify(
        base64.b64decode(delivered_conversation["sign"], validate=True),
        delivered_payload,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH,
        ),
        hashes.SHA256(),
    )

    decrypted_aes_key = bob_private_key.decrypt(
        base64.b64decode(delivered_conversation["crypted_aes_key"], validate=True),
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )
    assert decrypted_aes_key == aes_key
    print(
        "Bob fetched Alice's signed conversation, verified it, and decrypted "
        "the AES key with his private key."
    )

    run_id = uuid.uuid4().hex[:12]
    exchange = [
        ("Alice", "Bob", f"[{run_id}] Hi Bob!"),
        ("Bob", "Alice", f"[{run_id}] Hi Alice!"),
        ("Alice", "Bob", f"[{run_id}] Great, the conversation works."),
    ]
    first_timestamp = datetime.now(timezone.utc)
    encrypted_exchange = []
    for index, (sender, receiver, message) in enumerate(exchange):
        timestamp = first_timestamp + timedelta(seconds=index)
        encrypted_message = encrypt_message(
            aes_key, sender, receiver, message
        )
        encrypted_exchange.append(encrypted_message)
        request_json(
            base_url,
            "/msg/send",
            {
                "sender": sender,
                "receiver": receiver,
                "message": encrypted_message,
                "timestamp": timestamp.isoformat(),
            },
        )
        print(f"{sender} -> {receiver}: {message}")

    alice_messages = request_json(base_url, "/msg/sync/Alice")
    bob_messages = request_json(base_url, "/msg/sync/Bob")
    encrypted_exchange_set = set(encrypted_exchange)
    alice_exchange = [
        message
        for message in alice_messages
        if message["message"] in encrypted_exchange_set
    ]
    bob_exchange = [
        message
        for message in bob_messages
        if message["message"] in encrypted_exchange_set
    ]

    assert [message["sender"] for message in bob_exchange] == ["Alice", "Alice"]
    assert [message["sender"] for message in alice_exchange] == ["Bob"]

    assert [message["message"] for message in bob_exchange] == encrypted_exchange[::2]
    assert [message["message"] for message in alice_exchange] == encrypted_exchange[1::2]
    assert all(
        plaintext not in encrypted_message
        for (_, _, plaintext), encrypted_message in zip(exchange, encrypted_exchange)
    )

    bob_decrypted = [decrypt_message(decrypted_aes_key, message) for message in bob_exchange]
    alice_decrypted = [
        decrypt_message(decrypted_aes_key, message) for message in alice_exchange
    ]
    assert bob_decrypted == [exchange[0][2], exchange[2][2]], bob_decrypted
    assert alice_decrypted == [exchange[1][2]], alice_decrypted

    print(
        "Verified the server returned ciphertext only and both recipients "
        "decrypted their messages with the shared AES key."
    )
    print("Messaging flow test passed.")


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Test PKI registration and a three-message Alice/Bob exchange."
    )
    parser.add_argument(
        "--base-url",
        default=os.getenv("MSGRSA_API_URL", "http://localhost/api"),
        help="API base URL (default: MSGRSA_API_URL or http://localhost/api)",
    )
    args = parser.parse_args()

    try:
        run_test(args.base_url)
    except (AssertionError, InvalidSignature, KeyError, ValueError, RuntimeError) as error:
        print(f"Messaging flow test failed: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
