#!/usr/bin/env bash
set -euo pipefail

repository_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
credentials_directory="$repository_root/.vault-local"
credentials_path="$credentials_directory/credentials.json"
vault_address="http://127.0.0.1:8200"
temporary_env_file=""

cleanup() {
  if [[ -n "$temporary_env_file" && -f "$temporary_env_file" ]]; then
    rm -f "$temporary_env_file"
  fi
  unset VAULT_TOKEN VAULT_ADDR
}
trap cleanup EXIT

cd "$repository_root"
export VAULT_ADDR="$vault_address"
umask 077
mkdir -p "$credentials_directory"
chmod 700 "$credentials_directory"

export MYSQL_ROOT_PASSWORD="vault-bootstrap-placeholder"
export MYSQL_DATABASE="vault-bootstrap-placeholder"
export MYSQL_USER="vault-bootstrap-placeholder"
export MYSQL_PASSWORD="vault-bootstrap-placeholder"

docker compose up -d vault

seal_status=""
for _ in $(seq 1 60); do
  seal_status="$(curl --silent --show-error --fail "$vault_address/v1/sys/seal-status" 2>/dev/null || true)"
  if [[ -n "$seal_status" ]]; then
    break
  fi
  sleep 1
done
if [[ -z "$seal_status" ]]; then
  echo "Vault did not become available at http://localhost:8200." >&2
  exit 1
fi

initialized="$(printf '%s' "$seal_status" | python3 -c 'import json,sys; print(str(json.load(sys.stdin)["initialized"]).lower())')"
if [[ "$initialized" == "false" ]]; then
  if [[ -f "$credentials_path" ]]; then
    echo "Vault is uninitialized but local recovery credentials exist. Check the vault_data volume before proceeding." >&2
    exit 1
  fi

  init_json="$(docker compose exec -T -e VAULT_ADDR vault vault operator init -key-shares=5 -key-threshold=3 -format=json)"
  printf '%s\n' "$init_json" > "$credentials_path"
  chmod 600 "$credentials_path"
elif [[ ! -f "$credentials_path" ]]; then
  echo "Vault is already initialized, but .vault-local/credentials.json is missing. Restore your recovery credentials before continuing." >&2
  exit 1
fi

if [[ "$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["root_token"])' "$credentials_path")" == "" ]]; then
  echo "The local Vault recovery file is incomplete." >&2
  exit 1
fi

mapfile -t unseal_keys < <(python3 - "$credentials_path" <<'PY'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as credentials_file:
    credentials = json.load(credentials_file)
for key in credentials.get("unseal_keys_b64", []):
    print(key)
PY
)
if (( ${#unseal_keys[@]} < 3 )); then
  echo "The local Vault recovery file does not contain three unseal shares." >&2
  exit 1
fi

seal_status="$(curl --silent --show-error --fail "$vault_address/v1/sys/seal-status")"
sealed="$(printf '%s' "$seal_status" | python3 -c 'import json,sys; print(str(json.load(sys.stdin)["sealed"]).lower())')"
if [[ "$sealed" == "true" ]]; then
  for key in "${unseal_keys[@]:0:3}"; do
    printf '{"key":"%s"}' "$key" |
      curl --silent --show-error --fail \
        -H 'Content-Type: application/json' \
        --data-binary @- \
        "$vault_address/v1/sys/unseal" >/dev/null
  done
fi

seal_status="$(curl --silent --show-error --fail "$vault_address/v1/sys/seal-status")"
sealed="$(printf '%s' "$seal_status" | python3 -c 'import json,sys; print(str(json.load(sys.stdin)["sealed"]).lower())')"
if [[ "$sealed" == "true" ]]; then
  echo "Vault remains sealed after submitting three unseal shares." >&2
  exit 1
fi

root_token="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["root_token"])' "$credentials_path")"
export VAULT_TOKEN="$root_token"

vault_cli() {
  docker compose exec -T -e VAULT_ADDR -e VAULT_TOKEN vault vault "$@"
}

secret_mounts="$(vault_cli secrets list -format=json)"
if ! printf '%s' "$secret_mounts" | grep -Eq '"secret/"[[:space:]]*:'; then
  vault_cli secrets enable -path=secret kv-v2 >/dev/null
fi

auth_methods="$(vault_cli auth list -format=json)"
if ! printf '%s' "$auth_methods" | grep -Eq '"approle/"[[:space:]]*:'; then
  vault_cli auth enable approle >/dev/null
fi

database_secrets="$(python3 - <<'PY'
import json
import os
import secrets
import urllib.error
import urllib.request

vault_addr = os.environ["VAULT_ADDR"].rstrip("/")
vault_token = os.environ["VAULT_TOKEN"]


def read_secret(path):
    request = urllib.request.Request(
        f"{vault_addr}/v1/secret/data/{path}",
        headers={"X-Vault-Token": vault_token},
    )
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            return json.loads(response.read().decode("utf-8"))["data"]["data"]
    except urllib.error.HTTPError as error:
        if error.code == 404:
            return None
        raise


def write_secret(path, data):
    request = urllib.request.Request(
        f"{vault_addr}/v1/secret/data/{path}",
        data=json.dumps({"data": data}).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "X-Vault-Token": vault_token,
        },
        method="POST",
    )
    with urllib.request.urlopen(request, timeout=10) as response:
        response.read()


database = read_secret("messagerie/database")
if database is None:
    database = {
        "database_name": "msgrsa_db",
        "username": "db_user",
        "password": secrets.token_hex(32),
    }
    write_secret("messagerie/database", database)

mysql_root = read_secret("messagerie/mysql-root")
if mysql_root is None:
    mysql_root = {"password": secrets.token_hex(32)}
    write_secret("messagerie/mysql-root", mysql_root)

if not all(database.get(key) for key in ("database_name", "username", "password")):
    raise RuntimeError("Vault database credentials are incomplete.")
if not mysql_root.get("password"):
    raise RuntimeError("Vault MySQL root credential is incomplete.")

print(json.dumps({"database": database, "mysql_root": mysql_root}))
PY
)"
MYSQL_DATABASE="$(printf '%s' "$database_secrets" | python3 -c 'import json,sys; print(json.load(sys.stdin)["database"]["database_name"])')"
MYSQL_USER="$(printf '%s' "$database_secrets" | python3 -c 'import json,sys; print(json.load(sys.stdin)["database"]["username"])')"
MYSQL_PASSWORD="$(printf '%s' "$database_secrets" | python3 -c 'import json,sys; print(json.load(sys.stdin)["database"]["password"])')"
MYSQL_ROOT_PASSWORD="$(printf '%s' "$database_secrets" | python3 -c 'import json,sys; print(json.load(sys.stdin)["mysql_root"]["password"])')"
export MYSQL_DATABASE MYSQL_USER MYSQL_PASSWORD MYSQL_ROOT_PASSWORD

vault_cli policy write backend-secrets /vault/policies/backend-secrets.hcl >/dev/null
vault_cli write auth/approle/role/messagerie-backend \
  token_policies=backend-secrets \
  token_ttl=1h \
  token_max_ttl=4h \
  secret_id_ttl=0 \
  secret_id_num_uses=0 >/dev/null

role_id="$(vault_cli read -field=role_id auth/approle/role/messagerie-backend/role-id)"
stored_role_id="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("role_id", ""))' "$credentials_path")"
stored_secret_id="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("secret_id", ""))' "$credentials_path")"
if [[ "$role_id" != "$stored_role_id" || -z "$stored_secret_id" ]]; then
  secret_id="$(vault_cli write -f -field=secret_id auth/approle/role/messagerie-backend/secret-id)"
  VAULT_ROLE_ID="$role_id" VAULT_SECRET_ID="$secret_id" python3 - "$credentials_path" <<'PY'
import json
import os
import sys

with open(sys.argv[1], encoding="utf-8") as credentials_file:
    credentials = json.load(credentials_file)
credentials["role_id"] = os.environ["VAULT_ROLE_ID"]
credentials["secret_id"] = os.environ["VAULT_SECRET_ID"]
with open(sys.argv[1], "w", encoding="utf-8") as credentials_file:
    json.dump(credentials, credentials_file, indent=2)
    credentials_file.write("\n")
PY
  chmod 600 "$credentials_path"
  stored_secret_id="$secret_id"
fi

set_env_value() {
  local name="$1"
  local value="$2"
  local env_file="$repository_root/.env"
  temporary_env_file="$repository_root/.env.tmp.$$"
  touch "$env_file"
  awk -v name="$name" -v value="$value" '
    BEGIN { pattern = "^[[:space:]]*" name "="; replaced = 0 }
    $0 ~ pattern {
      if (!replaced) print name "=" value
      replaced = 1
      next
    }
    { print }
    END { if (!replaced) print name "=" value }
  ' "$env_file" > "$temporary_env_file"
  chmod 600 "$temporary_env_file"
  mv "$temporary_env_file" "$env_file"
  temporary_env_file=""
  chmod 600 "$env_file"
}

set_env_value VAULT_ROLE_ID "$role_id"
set_env_value VAULT_SECRET_ID "$stored_secret_id"

docker compose up -d --build
echo "Vault is unsealed and the backend has been started."
echo "Keep .vault-local/credentials.json private and back it up securely."
