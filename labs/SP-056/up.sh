#!/usr/bin/env bash
# Builds SP-056 beside SP-010: a backup of its systems, a vault that production can't reach, and a clean room with empty servers. Run again, it repairs what is missing.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd); KEYS=${LAB_HOME:?}/keys-service; L=$LAB_HOME/sp-056; P=$LAB_HOME/sp-010; E=$LAB_HOME/evidence/sp-056; export KEYS
. "$ROOT/services/certs.sh"; mkdir -p "$L"/{lab,settings,build,build-server,first,vault,phones/omar,phones/nia,phones/sol,phones/mei,shares/nia,shares/sol,shares/safe,team} "$L"/production/{code,keys,images} \
  "$L"/data/{backup,vault,store,store-log,vault-keys,rebuild,gate} "$L"/data/store/{buckets,versions,iam} "$L"/servers/{db,sign-in,login,leave,expenses}/{code,keys,state,conf,evidence} "$E"/vault-keys
# The recovery has an authority of its own. Production's certificates open nothing here, and these open nothing in production
authority "$L/recovery-ca" "recovery CA"; cp "$L/recovery-ca.pem" "$L/lab/"; cp "$C/ca.pem" "$C/identity-root.pem" "$L/lab/"; cp "$C/ca.pem" "$L/lab/trust.pem"
for p in backup-agent app-agent backup-server backup-vault vault-store vault-keys rebuild clean-gate; do mkdir -p "$L/keys/$p"; cert "$L/keys/$p/me" "$p.osa.test" serverAuth,clientAuth "DNS:$p.osa.test" "$L/recovery-ca"; done
for who in nia sol mei paul grace omar; do mkdir -p "$L/team/$who"; cert "$L/team/$who/me" "$who" clientAuth "DNS:$who.recovery.osa.test" "$L/recovery-ca"; done   # in real life each one is on a hardware key
[ -f "$L/keys/rebuild/rebuild.pem" ] || { openssl ecparam -name secp384r1 -genkey -noout -out "$L/keys/rebuild/rebuild.pem"; openssl ec -in "$L/keys/rebuild/rebuild.pem" -pubout -out "$L/lab/rebuild.pub" 2>/dev/null; }
cert "$L/keys/backup-agent/db" backup clientAuth DNS:backup-agent.osa.test; cp "$HERE"/settings/* "$L/settings/"
# What production has beside its data: the code as it was released, the certificates that it trusts, and the images that run, by digest
cp "$P"/build/*.py "$P/build/apps.json" "$ROOT/services/sign-in/door.conf" "$ROOT/services/sign-in/database/hba.conf" "$L/production/code/"; cp "$LAB_HOME"/sign-in/server/trust/*.pem "$L/production/keys/"
docker ps --filter name=osa-sign-in --filter name=osa-sp-010 --format '{{.Names}} {{.Image}}' | sort > "$L/production/images/images.txt"
python3 -B "$HERE/helpers.py" approve "$L/production/code" "$L/settings/approved-code.json"
quiet() { local out; out=$("$@" 2>&1) || { grep -i "error\|failed" <<<"$out" || tail -5 <<<"$out"; exit 1; }; }
cp "$HERE"/plane/* "$L/build/"; cp "$HERE"/server/{Dockerfile,boot.py,spire-agent} "$L/build-server/"
quiet docker build -q --build-arg "BASE=$LAB_PYTHON" -t osa-recovery:lab "$L/build" & a=$!
quiet docker build -q --build-arg "BASE=$LAB_PYTHON" -t osa-clean-server:lab "$L/build-server" & b=$!
wait $a && wait $b || exit 1
# In the clean room these names lead to the rebuilt servers. After a real attack, the company's DNS would lead there too
python3 -B "$HERE/helpers.py" hosts "$LAB_HOME/network/hosts" "$L/room-hosts"
docker exec -i osa-sign-in-db-1 psql -U keycloak -qAt < "$HERE/reader.sql" >/dev/null
[ -f "$L/keys/backup-server/repository.key" ] || openssl rand -hex 32 > "$L/keys/backup-server/repository.key"
[ -f "$L/vault/accounts.json" ] || python3 -B "$HERE/helpers.py" accounts "$L/vault"
dc() { docker compose -f "$HERE/compose.yaml" "$@"; }
quiet dc up -d --quiet-pull vault-store vault-keys
if [ ! -f "$L/keys-done" ]; then   # the key of the copies, and an authority for new servers that the company's devices will trust. Both go into the vault, and their files go
  cp "$L/keys/backup-server/repository.key" "$L/first/"
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes -keyout "$L/first/services-ca-key.pem" -out "$L/first/ca.csr" -subj "/O=OSA labs/CN=services after a recovery" 2>/dev/null
  openssl x509 -req -in "$L/first/ca.csr" -CA "$KEYS/ca.pem" -CAkey "$KEYS/ca-key.pem" -days 90 -out "$L/first/services-ca.pem" -extfile <(printf 'basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\n') 2>/dev/null
  docker run --rm --network osa-recovery -u "$LAB_UID:$LAB_GID" --cap-drop ALL --tmpfs /tmp:mode=1777 -e HOME=/tmp -v "$LAB_HOME/network/hosts:/etc/hosts:ro" -v "$L/lab:/lab:ro" -v "$L/keys/backup-vault:/keys:ro" -v "$L/first:/first" -v "$L/shares:/shares" \
    -v "$HERE/vaultkeys/first.sh:/first.sh:ro" --entrypoint sh "$(sed -n 's/^ *image: \(openbao.*\)/\1/p' "$HERE/compose.yaml")" /first.sh
  rm -f "$L"/first/*; touch "$L/keys-done"
fi
dc exec -T vault-store sh -c 'versitygw admin --access "$ROOT_ACCESS_KEY" --secret "$ROOT_SECRET_KEY" --region lab --allow-insecure --endpoint-url https://127.0.0.1:8443 create-user --access writer --secret "$1" --role user' sh "$(sed 's/^WRITER_KEY=//' "$L/vault/writer.env")" >/dev/null 2>&1 || true
docker run --rm --network osa-recovery -u "$LAB_UID:$LAB_GID" -v "$LAB_HOME/network/hosts:/etc/hosts:ro" -v "$L/lab:/lab:ro" -v "$L/vault/accounts.json:/accounts.json:ro" -v "$HERE/store.py:/store.py:ro" osa-recovery:lab python -B /store.py
quiet dc up -d --quiet-pull
for s in backup-agent:"the agent is ready" app-agent:"the agent is ready" backup-server:"the backup server is ready" vault:"the vault is ready" rebuild:"pipeline is ready" gate:"the clean room is closed" clean-leave:"empty, and waiting" clean-expenses:"empty, and waiting"; do
  for _ in $(seq 160); do dc logs --no-log-prefix "${s%%:*}" 2>&1 | grep "${s#*:}" >/dev/null && continue 2; sleep 0.5; done; echo "${s%%:*} isn't ready: docker logs osa-sp-056-${s%%:*}-1"; exit 1
done
python3 -B "$HERE/helpers.py" copied "$L/data/vault/arrived.json"
echo "production has a backup, the vault has a copy of it that nobody can delete, and the clean room is empty"
