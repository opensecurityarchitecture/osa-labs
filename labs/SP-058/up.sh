#!/usr/bin/env bash
# Builds SP-058 on top of SP-057, whose key service signs its releases. Run again, it repairs what is missing.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd); KEYS=${LAB_HOME:?}/keys-service; L=$LAB_HOME/sp-058; E=$LAB_HOME/evidence/sp-058; export KEYS
. "$ROOT/services/certs.sh"; mkdir -p "$L"/{public,news,supplier,intake,door,till,state,out,maker} "$L"/join/{code,builder} "$E/door"
cert "$KEYS/people/noor" noor clientAuth DNS:noor.people.osa.test
cert "$L/public/public" public.osa.test serverAuth DNS:public.osa.test
cert "$L/intake/intake" intake.osa.test serverAuth DNS:intake.osa.test
cert "$L/till/till" till.osa.test serverAuth DNS:till.osa.test
cert "$L/door/code" code.osa.test serverAuth DNS:code.osa.test; cat "$C/ca.pem" "$C/identity-root.pem" > "$L/door/clients.pem"
# A made-up supplier: an update with its signature, its parts list and a note on known flaws. A second one was altered after it was signed.
if [ ! -f "$L/supplier.pub" ]; then
  M=$L/maker; openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out "$M/key.pem" 2>/dev/null
  (cd "$M" && COSIGN_PASSWORD='' "$LAB_HOME/bin/cosign" import-key-pair --yes --key key.pem --output-key-prefix supplier >/dev/null 2>&1); cp "$M/supplier.pub" "$L/supplier.pub"
  for v in 2.3 2.4; do
    f=$L/supplier/till-printer-$v; mkdir -p "$M/$v"; echo "made-up printer driver $v" > "$M/$v/driver.txt"; tar -C "$M/$v" -czf "$f.tar.gz" driver.txt
    COSIGN_PASSWORD='' "$LAB_HOME/bin/cosign" sign-blob --yes --key "$M/supplier.key" --use-signing-config=false --tlog-upload=false --bundle "$f.sig.json" "$f.tar.gz" >/dev/null 2>&1
    echo '{"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [{"type": "library", "name": "made-up-fonts", "version": "'$v'"}]}' > "$f.sbom.json"
    echo '{"@context": "https://openvex.dev/ns/v0.2.0", "statements": [{"vulnerability": {"name": "LAB-2026-0001"}, "products": [{"@id": "till-printer@'$v'"}], "status": "not_affected"}]}' > "$f.vex.json"
  done
  echo "altered afterwards" > "$M/2.4/driver.txt"; tar -C "$M/2.4" -czf "$L/supplier/till-printer-2.4.tar.gz" driver.txt; chmod 644 "$L"/supplier/* "$L/supplier.pub"
fi
# One token lets a build machine join. The code server reads one copy, and root on the build machine the other.
if ! sudo test -f "$L/join/code/registration"; then
  T=$(openssl rand -hex 24); for f in code builder; do echo "$T" | sudo tee "$L/join/$f/registration" >/dev/null; sudo chmod 400 "$L/join/$f/registration"; done
  docker rm -f osa-sp-058-door-1 osa-sp-058-code-1 >/dev/null 2>&1 || true   # the code server reads the token as it starts. Its data is in a volume
fi
install -m 644 "$C/ca.pem" "$L/join/ca.pem"   # the build machine runs as somebody else, and has to read this
sudo chown -R 1000:1000 "$L/join/code"; sudo chown -R 0:0 "$L/join/builder"
# Once: with SP-071 beside it, nobody may read or change this key afterwards without the workflow
[ -f "$L/release.pub" ] || docker run --rm --network osa-admin -u "$LAB_UID:$LAB_GID" -v "$LAB_HOME/network/hosts:/etc/hosts:ro" -v "$KEYS/certs:/keys/certs:ro" -v "$KEYS/people:/keys/people:ro" \
  -v "$L/out:/out" -v "$HERE/setup-keys.py:/setup.py:ro" "$LAB_PYTHON" python /setup.py
[ -f "$L/release.pub" ] || cp "$L/out/release.pub" "$L/release.pub"
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT; cp "$HERE"/plane/* "$LAB_HOME/bin/cosign" "$LAB_HOME/bin/trivy" "$T/"
made() { local out; out=$(docker build -q "$@" 2>&1) || { echo "$out" | tail -5; exit 1; }; }
made -t osa-supply:lab "$T"; made --build-arg "PYTHON=$LAB_PYTHON" -t osa-builder:lab "$HERE/builder"
python3 "$ROOT/services/identity/register.py" SP-058
dc() { docker compose -f "$HERE/compose.yaml" "$@"; }
out=$(dc up -d --quiet-pull code public 2>&1) || { echo "$out" | tail -3; exit 1; }
g() { dc exec -T code gitea admin user "$@" </dev/null; }
for _ in $(seq 60); do g list >/dev/null 2>&1 && break; sleep 0.5; done
g list 2>/dev/null | grep -w setup >/dev/null || g create --username setup --email setup@osa.test --random-password --must-change-password=false --admin >/dev/null
docker run --rm --network container:osa-sp-058-code-1 -v "$HERE/seed:/seed:ro" -v "$HERE/plane/rules.json:/rules.json:ro" -v "$HERE/setup.py:/setup.py:ro" "$LAB_PYTHON" python /setup.py
out=$(dc up -d 2>&1) || { echo "$out" | tail -3; exit 1; }
for s in intake signer till; do
  for _ in $(seq 60); do dc logs --no-log-prefix $s 2>&1 | grep "the $s is ready" >/dev/null && continue 2; sleep 0.5; done; echo "the $s isn't ready: docker logs osa-sp-058-$s-1"; exit 1
done
echo "the way in, the code server, the signer and the till are ready"
