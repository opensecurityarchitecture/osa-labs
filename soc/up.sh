#!/usr/bin/env bash
# Makes the certificates and passwords on this machine, then starts the virtual SOC.
set -euo pipefail; trap 'echo "the virtual SOC didn'"'"'t start: soc/up.sh stopped at line $LINENO" >&2' ERR
export SOC=${LAB_HOME:?}/soc; C=$SOC/certs; P=$SOC/credentials; umask 077; mkdir -p "$C" "$P"
if [ ! -f "$C/ca.pem" ]; then
  openssl req -x509 -newkey rsa:3072 -nodes -days 90 -keyout "$C/ca-key.pem" -out "$C/ca.pem" -subj "/C=US/L=California/O=Wazuh/OU=Wazuh/CN=osa-labs CA" \
    -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null
  cert() { # file, common name, names
    openssl req -newkey rsa:3072 -nodes -keyout "$C/$1-key.pem" -out "$C/$1.csr" -subj "/C=US/L=California/O=Wazuh/OU=Wazuh/CN=$2" 2>/dev/null
    openssl x509 -req -in "$C/$1.csr" -CA "$C/ca.pem" -CAkey "$C/ca-key.pem" -CAcreateserial -days 90 -out "$C/$1.pem" -extfile <(printf 'basicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth,clientAuth\nsubjectAltName=%s\n' "$3") 2>/dev/null; rm "$C/$1.csr"; }
  cert indexer wazuh.indexer DNS:wazuh.indexer,DNS:localhost,IP:127.0.0.1
  cert admin admin DNS:admin
  cert remoted wazuh.manager DNS:wazuh.manager,DNS:localhost,IP:127.0.0.1
  cert apid wazuh.manager DNS:wazuh.manager,DNS:localhost,IP:127.0.0.1
  cert dashboard wazuh.dashboard DNS:wazuh.dashboard,DNS:localhost,IP:127.0.0.1
  # Wazuh's containers want root as owner. Their own group, 101, reads all but the administrator's pair.
  sudo chown 0:101 "$C"/{ca,indexer,indexer-key,remoted,remoted-key,apid,apid-key,dashboard,dashboard-key}.pem; sudo chmod 640 "$C"/{ca,indexer,indexer-key,remoted,remoted-key,apid,apid-key,dashboard,dashboard-key}.pem
  sudo chown 0:0 "$C"/admin{,-key}.pem; sudo chmod 600 "$C"/admin{,-key}.pem
fi
sudo install -m 644 "$C/ca.pem" "$C/ca.crt"; sudo chown "$(id -u)" "$C/ca.crt"
if [ ! -f "$P/indexer.env" ]; then
  pw() { echo "$(openssl rand -hex 12)Aa1."; }
  A=$(pw) K=$(pw) M=$(pw) I=$(pw) W=$(pw)
  printf 'WAZUH_INDEXER_ADMIN_PASSWORD=%s\nWAZUH_INDEXER_KIBANASERVER_PASSWORD=%s\nWAZUH_INDEXER_MANAGER_PASSWORD=%s\n' "$A" "$K" "$M" > "$P/indexer.env"
  printf 'WAZUH_INDEXER_MANAGER_PASSWORD=%s\nWAZUH_MANAGER_API_PASSWORD=%s\nWAZUH_MANAGER_WUI_PASSWORD=%s\n' "$M" "$I" "$W" > "$P/manager.env"
  printf 'WAZUH_INDEXER_KIBANASERVER_PASSWORD=%s\nWAZUH_MANAGER_WUI_PASSWORD=%s\n' "$K" "$W" > "$P/dashboard.env"
fi
docker compose version >/dev/null 2>&1 || sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends docker-compose-v2 >/dev/null
dc() { docker compose -f "$ROOT/soc/compose.yaml" "$@"; }
in_manager() { dc exec -T manager "$@"; }
s=$SECONDS; touch "$P/collector.env"; mkdir -p "$LAB_HOME/evidence/events" "$LAB_HOME/evidence/audit"
dc up -d --wait --wait-timeout 600 --quiet-pull indexer manager dashboard 2>&1 | tail -4
# The lab looks for attacks. It leaves out Wazuh's feed of known flaws, which is large.
if in_manager grep -A1 '<vulnerability-detection>' /etc/wazuh-manager/wazuh-manager.conf | grep yes >/dev/null; then
  in_manager sed -i '/<vulnerability-detection>/,/<\/vulnerability-detection>/ s/<enabled>yes/<enabled>no/' /etc/wazuh-manager/wazuh-manager.conf; dc restart manager >/dev/null 2>&1; dc up -d --wait manager >/dev/null 2>&1
fi
if ! grep -q 'TOKEN=.' "$P/collector.env"; then   # the manager counts as healthy a moment before it gives out tokens
  for _ in $(seq 30); do
    T=$(in_manager /var/wazuh-manager/bin/wazuh-manager-authd --create-enrollment-token --address wazuh.manager --embed-ca --max-uses 1 --ttl 1h --description collector 2>"$SOC/token.log" | tail -1) && [ -n "$T" ] && break
    T=; sleep 2
  done
  [ -n "$T" ] || { echo "the manager gave out no token for the collector: $(tail -1 "$SOC/token.log")" >&2; exit 1; }
  echo "WAZUH_ENROLLMENT_TOKEN=$T" > "$P/collector.env"
fi
dc up -d --wait --quiet-pull collector 2>&1 | tail -2
[ $# -eq 0 ] || python3 "$ROOT/soc/load.py" "$@"
echo "the virtual SOC is up in $((SECONDS - s)) seconds: https://localhost:8443, user admin. The password is in $P/indexer.env"
