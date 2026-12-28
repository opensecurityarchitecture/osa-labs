# shellcheck shell=bash
# Certificates for the lab's own machines and people, made on the spot. Source this file with KEYS set.
# The lab CA signs the parts that have to stand before any identity can be issued. Workloads get theirs from the identity service.
umask 077; mkdir -p "$KEYS/certs" "$KEYS/people"; C=$KEYS/certs
authority() { # file, name
  [ -f "$1.pem" ] || openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes -days 90 -keyout "$1-key.pem" -out "$1.pem" -subj "/O=OSA labs/CN=$2" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null; }
cert() { # file, common name, use, names, authority
  [ -f "$1.pem" ] && return
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes -keyout "$1-key.pem" -out "$1.csr" -subj "/O=OSA labs/CN=$2" 2>/dev/null || { echo "no certificate for $2: is $(dirname "$1") there?" >&2; return 1; }
  openssl x509 -req -in "$1.csr" -CA "${5:-$KEYS/ca}.pem" -CAkey "${5:-$KEYS/ca}-key.pem" -days 30 -out "$1.pem" 2>/dev/null \
    -extfile <(printf 'basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=%s\nsubjectAltName=%s\n' "$3" "$4"); rm "$1.csr"; }
authority "$KEYS/ca" "lab CA"; cp "$KEYS/ca.pem" "$C/ca.pem"
