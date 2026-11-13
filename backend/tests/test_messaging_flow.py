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
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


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


def sign_pss(private_key: rsa.RSAPrivateKey, data: bytes) -> str:
    signature = private_key.sign(
        data,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH,
        ),
        hashes.SHA256(),
    )
    return base64.b64encode(signature).decode("ascii")


def verify_pss(public_key, signature_b64: str, data: bytes) -> None:
    public_key.verify(
        base64.b64decode(signature_b64, validate=True),
        data,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH,
        ),
        hashes.SHA256(),
    )


def encrypt_oaep(public_key, plaintext: bytes) -> str:
    ciphertext = public_key.encrypt(
        plaintext,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )
    return base64.b64encode(ciphertext).decode("ascii")


def decrypt_oaep(private_key: rsa.RSAPrivateKey, ciphertext_b64: str) -> bytes:
    return private_key.decrypt(
        base64.b64decode(ciphertext_b64, validate=True),
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )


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
    verify_pss(server_public_key, result["signature"], result["message"].encode("utf-8"))
    return serialization.load_pem_public_key(expected_key.encode("ascii"))


def message_associated_data(convo_number: int, sender: str) -> bytes:
    return json.dumps(
        {"convo_number": convo_number, "sender": sender},
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def canonical_message_payload(
    convo_number: int, sender: str, encrypted_message: str, timestamp_iso: str
) -> bytes:
    return json.dumps(
        {
            "convo_number": convo_number,
            "sender": sender,
            "message": encrypted_message,
            "timestamp": timestamp_iso,
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def encrypt_message(
    aes_key: bytes, convo_number: int, sender: str, plaintext: str
) -> str:
    nonce = secrets.token_bytes(12)
    ciphertext = AESGCM(aes_key).encrypt(
        nonce,
        plaintext.encode("utf-8"),
        message_associated_data(convo_number, sender),
    )
    return base64.b64encode(nonce + ciphertext).decode("ascii")


def decrypt_message(aes_key: bytes, message: dict) -> str:
    encrypted = base64.b64decode(message["message"], validate=True)
    nonce, ciphertext = encrypted[:12], encrypted[12:]
    plaintext = AESGCM(aes_key).decrypt(
        nonce,
        ciphertext,
        message_associated_data(message["convo_number"], message["sender"]),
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

    clients: dict[str, tuple[rsa.RSAPrivateKey, str]] = {}
    verified_public_keys = {}
    for name in ("Alice", "Bob", "Charles", "Eve"):
        private_key, public_key_pem = create_client_key_pair()
        clients[name] = (private_key, public_key_pem)
        registration = request_json(
            base_url,
            "/pki/register",
            {"name": name, "pub_key": public_key_pem},
        )
        assert registration == {"name": name}, registration

        signed_key = request_json(base_url, f"/pki/key/{quote(name, safe='')}")
        verified_public_keys[name] = verify_signed_key(signed_key, name, public_key_pem)
        print(f"Registered {name} and verified the signed public key.")

    alice_private_key, _ = clients["Alice"]
    aes_key = secrets.token_bytes(32)
    participants = ["Alice", "Bob", "Charles"]
    encrypted_aes_keys = [
        encrypt_oaep(verified_public_keys[name], aes_key) for name in participants
    ]
    convo_signature = sign_pss(alice_private_key, aes_key)

    created = request_json(
        base_url,
        "/msg/new",
        {
            "initiator": "Alice",
            "receivers": ["Bob", "Charles"],
            "encrypted_aes_keys": encrypted_aes_keys,
            "signature": convo_signature,
        },
    )
    assert created["status"] == "ok", created
    convo_number = created["convo_number"]
    print(f"Alice created group conversation #{convo_number} with Bob and Charles.")

    for name in participants:
        user_convos = request_json(base_url, f"/msg/conversations/{quote(name, safe='')}")
        assert any(
            convo["convo_number"] == convo_number
            and convo["initiator"] == "Alice"
            and convo["members"] == sorted(participants)
            for convo in user_convos["conversations"]
        ), user_convos

        delivered = request_json(
            base_url, f"/msg/conversation/{convo_number}/{quote(name, safe='')}"
        )
        member_private_key, _ = clients[name]
        decrypted_key = decrypt_oaep(member_private_key, delivered["encrypted_aes_key"])
        assert decrypted_key == aes_key
        verify_pss(verified_public_keys[delivered["initiator"]], delivered["signature"], decrypted_key)

    print("All members discovered the conversation, decrypted their AES key, and verified Alice's signature.")

    run_id = uuid.uuid4().hex[:12]
    exchange = [
        ("Alice", f"[{run_id}] Hi Bob and Charles!"),
        ("Bob", f"[{run_id}] Hi Alice!"),
        ("Charles", f"[{run_id}] Hi everyone!"),
    ]
    first_timestamp = datetime.now(timezone.utc).replace(microsecond=0)
    encrypted_exchange = []
    for index, (sender, plaintext) in enumerate(exchange):
        timestamp_iso = (first_timestamp + timedelta(seconds=index)).isoformat()
        encrypted_message = encrypt_message(aes_key, convo_number, sender, plaintext)
        encrypted_exchange.append(encrypted_message)
        sender_private_key, _ = clients[sender]
        msg_signature = sign_pss(
            sender_private_key,
            canonical_message_payload(convo_number, sender, encrypted_message, timestamp_iso),
        )
        sent = request_json(
            base_url,
            "/msg/send",
            {
                "convo_number": convo_number,
                "sender": sender,
                "message": encrypted_message,
                "timestamp": timestamp_iso,
                "signature": msg_signature,
            },
        )
        assert sent["status"] == "sent", sent
        print(f"{sender} -> convo #{convo_number}: {plaintext}")

    assert all(
        plaintext not in encrypted_message
        for (_, plaintext), encrypted_message in zip(exchange, encrypted_exchange)
    )

    expected_plaintexts = [text for _, text in exchange]
    first_msg_id = None
    for name in participants:
        synced = request_json(
            base_url, f"/msg/sync/{convo_number}/{quote(name, safe='')}"
        )
        messages = synced["messages"]
        assert len(messages) == len(exchange), messages
        if first_msg_id is None:
            first_msg_id = messages[0]["id"]

        decrypted_texts = []
        for message in messages:
            msg_timestamp = datetime.fromisoformat(message["timestamp"]).astimezone(timezone.utc)
            verify_pss(
                verified_public_keys[message["sender"]],
                message["signature"],
                canonical_message_payload(
                    message["convo_number"],
                    message["sender"],
                    message["message"],
                    msg_timestamp.isoformat(),
                ),
            )
            decrypted_texts.append(decrypt_message(aes_key, message))

        assert decrypted_texts == expected_plaintexts, (name, decrypted_texts)

    incremental = request_json(
        base_url, f"/msg/sync/{convo_number}/Bob?after_id={first_msg_id}"
    )
    assert [decrypt_message(aes_key, m) for m in incremental["messages"]] == expected_plaintexts[1:]

    try:
        request_json(base_url, f"/msg/sync/{convo_number}/Eve")
        raise AssertionError("Expected non-member Eve to be rejected with 403")
    except RuntimeError as error:
        assert "(403)" in str(error), str(error)

    print(
        "Verified all members synced full + incremental history, verified RSA-PSS "
        "signatures, decrypted AES-GCM messages, and rejected non-member access (403)."
    )
    print("Messaging flow test passed.")


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Test PKI registration and a group encrypted/signed conversation flow."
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
