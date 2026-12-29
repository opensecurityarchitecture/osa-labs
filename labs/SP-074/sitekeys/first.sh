#!/bin/sh
# Runs once in each site's key service. Both get the same two keys from set-up, each under its own policy, and the first token is revoked at the end.
set -eu
umask 077
export BAO_ADDR=https://localhost:8200 BAO_CACERT=/lab/sites-ca.pem
for _ in $(seq 60); do bao status -format=json 2>/dev/null | grep '"initialized"' >/dev/null && break; sleep 0.5; done
if bao status -format=json | grep '"initialized": true' >/dev/null; then exit 0; fi
bao operator init -recovery-shares=1 -recovery-threshold=1 -format=json > /safe/first.json
BAO_TOKEN=$(sed -n 's/.*"root_token": "\(.*\)".*/\1/p' /safe/first.json); export BAO_TOKEN
for _ in $(seq 60); do bao status >/dev/null 2>&1 && bao token lookup >/dev/null 2>&1 && break; sleep 0.5; done
bao secrets enable transit >/dev/null
bao transit import transit/keys/bookings @/first/bookings.b64 type=aes256-gcm96 >/dev/null
bao transit import transit/keys/tokens @/first/tokens.b64 type=ecdsa-p384 >/dev/null
printf 'path "transit/encrypt/bookings" { capabilities = ["update"] }\npath "transit/decrypt/bookings" { capabilities = ["update"] }\npath "transit/sign/tokens" { capabilities = ["update"] }\npath "transit/verify/tokens" { capabilities = ["update"] }\n' | bao policy write booking - >/dev/null
bao auth enable cert >/dev/null
bao write auth/cert/certs/service certificate=@/lab/sites-ca.pem allowed_common_names="booking-$SITE-a,booking-$SITE-b" token_policies=booking token_ttl=1h token_max_ttl=1h >/dev/null
bao token revoke -self >/dev/null
sed -i '/root_token/d' /safe/first.json
echo "the key service at $SITE has its keys"
