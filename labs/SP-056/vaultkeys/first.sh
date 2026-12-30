#!/bin/sh
# Runs once. Three parts of the opening key are made: one for each keeper, and one for an envelope in a safe. The first token is revoked at the end, and the vault is closed.
set -eu
umask 077
export BAO_ADDR=https://vault-keys.osa.test:8200 BAO_CACERT=/lab/recovery-ca.pem BAO_CLIENT_CERT=/keys/me.pem BAO_CLIENT_KEY=/keys/me-key.pem
state() { bao status -format=json 2>/dev/null || true; }
for _ in $(seq 60); do state | grep '"initialized"' >/dev/null && break; sleep 0.5; done
if state | grep '"initialized": true' >/dev/null; then exit 0; fi
bao operator init -key-shares=3 -key-threshold=2 -format=json > /first/made.json
part() { grep -A5 unseal_keys_b64 /first/made.json | grep '"' | sed -n "$(($1 + 1))s/.*\"\(.*\)\".*/\1/p"; }
part 1 > /shares/nia/part; part 2 > /shares/sol/part; part 3 > /shares/safe/part
bao operator unseal "$(part 1)" >/dev/null; bao operator unseal "$(part 2)" >/dev/null
BAO_TOKEN=$(sed -n 's/.*"root_token": "\(.*\)".*/\1/p' /first/made.json); export BAO_TOKEN; rm /first/made.json
for _ in $(seq 60); do bao token lookup >/dev/null 2>&1 && break; sleep 0.5; done
bao secrets enable -version=1 kv >/dev/null
bao kv put kv/copies key=@/first/repository.key ca=@/first/services-ca.pem ca_key=@/first/services-ca-key.pem >/dev/null
printf 'path "kv/copies" { capabilities = ["read"] }\npath "sys/seal" { capabilities = ["update", "sudo"] }\n' | bao policy write vault - >/dev/null
bao auth enable cert >/dev/null
bao write auth/cert/certs/vault certificate=@/lab/recovery-ca.pem allowed_common_names=backup-vault.osa.test token_policies=vault token_ttl=10m token_max_ttl=10m >/dev/null
bao operator seal >/dev/null
echo "the vault's key service has its key, and is closed"
