import base64
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from services import pki_service


def encoded_private_key() -> str:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    private_key = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    return base64.b64encode(private_key).decode("ascii")


class VaultSigningKeyTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.env_path = Path(self.temp_dir.name) / ".env"
        self.vault_environment = patch.dict(
            os.environ,
            {
                "VAULT_ADDR": "http://vault.test:8200",
                "VAULT_ROLE_ID": "role-id",
                "VAULT_SECRET_ID": "secret-id",
                "SERVER_ENV_FILE": str(self.env_path),
            },
        )
        self.vault_environment.start()
        self.server_private_key = encoded_private_key()
        pki_service._signing_key = None

    def tearDown(self) -> None:
        self.vault_environment.stop()
        self.temp_dir.cleanup()
        pki_service._signing_key = None

    def test_migrates_legacy_key_to_vault_and_removes_private_key_from_file(self):
        self.env_path.write_text(
            f"SERVER_PRIVATE_KEY={self.server_private_key}\n"
            "SERVER_PUBLIC_KEY=public-key\n",
            encoding="utf-8",
        )
        vault_request = patch.object(
            pki_service,
            "_vault_request",
            side_effect=[
                {"auth": {"client_token": "vault-client-token"}},
                pki_service._VaultSecretNotFound(),
                {},
            ],
        )

        with vault_request as mocked_request:
            pki_service.initialize_signing_key()

        self.assertIsNotNone(pki_service._signing_key)
        self.assertEqual(
            pki_service._signing_key.key_size,
            2048,
        )
        self.assertNotIn(
            "SERVER_PRIVATE_KEY=",
            self.env_path.read_text(encoding="utf-8"),
        )
        self.assertIn(
            "SERVER_PUBLIC_KEY=public-key",
            self.env_path.read_text(encoding="utf-8"),
        )
        self.assertEqual(
            mocked_request.call_args_list[2].kwargs["payload"],
            {"data": {"server_private_key": self.server_private_key}},
        )

    def test_loads_existing_vault_key_without_rewriting_it(self):
        with patch.object(
            pki_service,
            "_vault_request",
            side_effect=[
                {"auth": {"client_token": "vault-client-token"}},
                {
                    "data": {
                        "data": {"server_private_key": self.server_private_key}
                    }
                },
            ],
        ) as mocked_request:
            pki_service.initialize_signing_key()

        self.assertEqual(pki_service._signing_key.key_size, 2048)
        self.assertEqual(mocked_request.call_count, 2)

    def test_loads_database_url_from_vault(self):
        with patch.object(
            pki_service,
            "_vault_request",
            side_effect=[
                {"auth": {"client_token": "vault-client-token"}},
                {
                    "data": {
                        "data": {
                            "database_name": "msgrsa_db",
                            "username": "app_user",
                            "password": "p@ss:/#word",
                        }
                    }
                },
            ],
        ) as mocked_request:
            database_url = pki_service.load_database_url()

        self.assertEqual(
            mocked_request.call_args_list[1].args[1:3],
            ("secret/data/messagerie/database", "GET"),
        )
        self.assertEqual(database_url.drivername, "mysql+pymysql")
        self.assertEqual(database_url.username, "app_user")
        self.assertEqual(database_url.password, "p@ss:/#word")
        self.assertEqual(database_url.host, "mysql")
        self.assertEqual(database_url.port, 3306)
        self.assertEqual(database_url.database, "msgrsa_db")


if __name__ == "__main__":
    unittest.main()
