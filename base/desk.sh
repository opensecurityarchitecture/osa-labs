#!/usr/bin/env bash
# Signs in as one of the people in a lab on the lab network, from the zone where that person works.
# With a command it runs that, and without one it opens a shell. A person's "desk" in guide.json says which:
#   keys        the key service's own tool, signed in with that person's certificate. AREA picks another area of the key service
#   custodian   the same tool with one part of the opening key, in /part, and nobody signed in
#   critical    a critical workstation, with an account of its own and the command that asks for a critical action
#   supply      a desk with the command that asks for packages, reviews changes and approves releases
#   crypto      a desk with OpenSSL 3.5 and the command that moves the lab to new cryptography. Each person sees only their own part of it
#   access      a desk with the command that asks for access to a system, approves it and opens the session. The zone depends on the person's work
#   pipeline    a supply desk with the command for the infrastructure and its pipeline as well
#   office      a desk with a browser, a passkey and a phone. AWAY=1 puts the desk outside, and WITH=device leaves the spare key at home
#   monitor     a desk with the monitoring team's command and that person's own certificate from the monitoring platform. Mei and Ana have a key for SSH there, and Ana sits at the laptop itself
#   assist      the same desk with the command `ai` as well, for the AI in security operations
#   zones       a desk with the network team's command, and one that tries a connection. Ana's is an office computer in the users' zone
#   shop        the website: a customer's browser for Lea and Kit, and the commands `site` and `release` for the people who run it
#   signin      a browser on a computer that the company manages, and the command for the settings of the sign-in service. OWN=1 takes a computer of their own
#   api         the shop's app on a customer's phone, the warehouse's program, or the command for the API's contract. It depends on the person
#   work        a computer with the applications that open through one gateway. It has the company's certificate, except for Kit's. AWAY=1 puts it outside
#   cards       the payment lab: a browser that pays for Lea, the till and its card terminal for Paul, the payments for Ines, the alerts and records for Omar
#   dmz         a desk with the command for the DMZ, and the network team's two. Lea is outside, Ana at an office computer, and Omar has the records
#   sites       the booking service at two sites: a customer's page for Lea, and the command `failover` for the people who run it. A critical account has a move key
#   vault       the recovery team's desks: the backup, the vault or the clean room, by the command. ROOM=1 stays in the clean room. `office` opens the rebuilt applications
#   patches     the command for flaws and their fixes. Lea is a customer outside, and Ana sits at an office computer
#   incident    the command for a case, in the response team's own zone. Lea is a customer, Ana sits at an office computer, and Nils has an administrator's everyday account
#   agents      the command for AI agents: give one a task, decide what it may not do alone, and stop it. Omar sits with security operations
#   data        the command for important data: open it, send it by an approved way, and look into a case. Omar sits with security operations, Mei with the administrators, and Vera and Tom outside
#   app         a container among the applications that no team has registered
set -euo pipefail
LAB=$1 WHO=$2; shift 2; KEYS=$LAB_HOME/keys-service
read -r DESK PART <<<"$(python3 "$ROOT/base/guide.py" desk "$(basename "$LAB")" "$WHO")"
read -ra AT <<<"${DESK_OPTIONS:-}"   # for somebody who was invited: a name, and limits
[ ! -d "$LAB_HOME/sp-010/devices" ] || mkdir -p "$LAB_HOME/sp-010/devices/$WHO"   # a folder that Docker makes belongs to root, and nobody at the desk can write there
SAID=("$@")   # the command and its first word. An invited player's words, and a playbook's, come as one text behind `sh -c`
[ "${1:-} ${2:-}" != "sh -c" ] || { [[ $3 =~ (^|[^a-z-])(vault|office|incident|data)\ ([a-z-]+) ]] && SAID=("${BASH_REMATCH[2]}" "${BASH_REMATCH[3]}"); } || SAID=()
HOSTS=$LAB_HOME/network/hosts; [ "$DESK ${SAID[0]:-}" != "vault office" ] || HOSTS=$LAB_HOME/sp-056/room-hosts   # a computer whose DNS leads to the rebuilt servers
AT=(docker run --rm -i --init --dns=127.0.0.1 --label osa.lab/desk="$WHO" "${AT[@]}" -v "$HOSTS:/etc/hosts:ro"); [ ! -t 0 ] || AT+=(-t)
[ $# -gt 0 ] || { python3 "$ROOT/base/banner.py" "$(basename "$LAB")" "$WHO"; AT+=(-w /tmp -e "PS1=$WHO@osa:\w\$ "); set -- sh; }   # /tmp is the desk's home. What the lab itself needs stands in /
BAO=$(sed -n 's/^ *image: //p' "$ROOT/services/keys/compose.yaml")
ADMIN=(--network osa-admin -u "$LAB_UID:$LAB_GID" --tmpfs /tmp:mode=1777 -e HOME=/tmp -e BAO_ADDR=https://keys.osa.test:8200 -e BAO_CACERT=/ca.pem -v "$KEYS/certs/ca.pem:/ca.pem:ro" --entrypoint sh)
beside() {   # somebody who works at a machine itself has that machine's network and its name, so an invited player's name gives way
  local w all=("${AT[@]}"); ZONE=container:$1; AT=(); for w in "${all[@]}"; do [[ $w == --hostname=* || $w == --dns=* ]] || AT+=("$w"); done
}
SIGN_IN=$(cat <<'EOF'
BAO_TOKEN=$(bao login -method=cert -token-only -client-cert=/me.pem -client-key=/me-key.pem name="$0") || exit 1
export BAO_TOKEN; exec "$@"
EOF
)
case $DESK in
  keys) [ "$WHO" != omar ] || { AT+=(-v "$LAB_HOME/evidence/sp-057:/evidence:ro"); [ ! -d "$LAB_HOME/evidence/sp-071/oversight" ] || AT+=(-v "$LAB_HOME/evidence/sp-071/oversight:/oversight:ro"); }
    exec "${AT[@]}" "${ADMIN[@]}" -e "BAO_NAMESPACE=${AREA-workloads}" -v "$KEYS/people/$WHO.pem:/me.pem:ro" -v "$KEYS/people/$WHO-key.pem:/me-key.pem:ro" "$BAO" -c "$SIGN_IN" "$WHO" "$@" ;;
  custodian) exec "${AT[@]}" "${ADMIN[@]}" -v "$KEYS/custodians/$PART:/part:ro" "$BAO" -c 'exec "$@"' sh "$@" ;;
  critical) H=$LAB_HOME/sp-071/holders
    exec "${AT[@]}" --network osa-admin -u "$LAB_UID:$LAB_GID" --tmpfs /tmp:mode=1777 -v "$KEYS/certs/ca.pem:/lab/ca.pem:ro" -v "$H/$WHO.pem:/me.pem:ro" -v "$H/$WHO-key.pem:/me-key.pem:ro" osa-critical:lab "$@" ;;
  supply) Z=osa-users; [ "$WHO" != omar ] || Z=osa-security
    exec "${AT[@]}" --network "$Z" -u "$LAB_UID:$LAB_GID" --tmpfs /tmp:mode=1777 -v "$KEYS/certs/ca.pem:/lab/ca.pem:ro" -v "$KEYS/people/$WHO.pem:/me.pem:ro" -v "$KEYS/people/$WHO-key.pem:/me-key.pem:ro" osa-supply:lab "$@" ;;
  pipeline) Z=osa-users; M=(); [ "$WHO" != omar ] || { Z=osa-security; M=(-v "$LAB_HOME/evidence/sp-028/archive:/archive:ro"); }
    exec "${AT[@]}" --network "$Z" -u "$LAB_UID:$LAB_GID" --tmpfs /tmp:mode=1777 -v "$KEYS/certs/ca.pem:/lab/ca.pem:ro" -v "$KEYS/people/$WHO.pem:/me.pem:ro" -v "$KEYS/people/$WHO-key.pem:/me-key.pem:ro" "${M[@]}" osa-pipeline:lab "$@" ;;
  crypto) L=$LAB_HOME/sp-040 E=$LAB_HOME/evidence/sp-040; Z=none; M=(-v "$L/conf:/conf:ro" -v "$L/served/trust.pem:/served/trust.pem:ro" -v "$E/inventory:/inventory")
    case $WHO in
      mei) Z=osa-admin; M=(-v "$L/conf:/conf" -v "$L/served:/served" -v "$L/trust:/trust" -v "$L/data:/data:ro" -v "$E/inventory:/inventory") ;;
      nia) Z=osa-admin; M=(-v "$L/conf:/conf:ro" -v "$L/served:/served" -v "$L/trust:/trust" -v "$L/data:/data" -v "$E/inventory:/inventory") ;;
      ana) M=(-v "$L/conf:/conf:ro" -v "$E/inventory:/inventory" -v "$L/served/code:/served/code" -v "$L/trust/code:/trust/code" -v "$L/trust/data:/trust/data" -v "$L/data:/data") ;;
      kit) Z=osa-outside; M=(-v "$L/served/trust.pem:/served/trust.pem:ro") ;;
    esac
    exec "${AT[@]}" --network "$Z" -u "$LAB_UID:$LAB_GID" --cap-drop ALL --tmpfs /tmp:mode=1777 -v "$LAB/policy:/policy:ro" -v "$E/logs:/logs:ro" "${M[@]}" osa-crypto:lab "$@" ;;
  access) L=$LAB_HOME/sp-037; Z=(--network osa-users); M=(-v "$KEYS/people/$WHO.pem:/me.pem:ro" -v "$KEYS/people/$WHO-key.pem:/me-key.pem:ro" -v "$KEYS/certs/identity-root.pem:/lab/identity-root.pem:ro")
    case $WHO in
      mei) Z=(--network osa-admin) ;;
      omar) Z=(--network osa-security); M+=(-v "$LAB_HOME/evidence/sp-037/access:/alerts:ro") ;;
      tom) Z=(--network osa-outside); M=(-v "$L/tom:/me:ro") ;;
      nia|sol) Z=(--network osa-admin --ip "$LAB_NET.50.60"); M=(-v "$L/emergency/$WHO:/safe:ro") ;;   # the computer beside the safe has an address of its own
    esac
    # Nothing on this disk can be changed, and nothing that is brought along can be started
    exec "${AT[@]}" "${Z[@]}" -u "$LAB_UID:$LAB_GID" --cap-drop ALL --security-opt no-new-privileges:true --read-only --tmpfs /tmp:mode=1777,noexec -e HOME=/tmp -v "$L/passwd:/etc/passwd:ro" \
      -v "$KEYS/certs/ca.pem:/lab/ca.pem:ro" -v "$L/known/hosts:/lab/known_hosts:ro" "${M[@]}" osa-access:lab "$@" ;;
  office) L=$LAB_HOME/sp-010; ZONE=osa-users; M=(); [ "$WHO" != idris ] || ZONE=osa-admin; [ "$WHO" != omar ] || M=(-v "$LAB_HOME/evidence/sp-010:/evidence:ro")
    case $WHO in
      vera) ZONE=osa-outside; M=(-e FIRM=1 -v "$KEYS/people/vera.pem:/me.pem:ro" -v "$KEYS/people/vera-key.pem:/me-key.pem:ro") ;;   # Vera works for the partner, which knows its people by a certificate
      kit) ZONE=osa-outside; M=(--ip 203.0.113.50 -v "$L/keys/copy:/keys:ro") ;;
    esac
    [ -z "${AWAY:-}" ] || ZONE=osa-outside
    exec "${AT[@]}" --network "$ZONE" -u "$LAB_UID:$LAB_GID" --cap-drop ALL --security-opt no-new-privileges:true --read-only --tmpfs /tmp:mode=1777 -e "WHO=$WHO" -e "WITH=${WITH:-}" \
      -v "$L/lab:/lab:ro" -v "$L/devices/$WHO:/device" -v "$L/phones/$WHO:/phone:ro" "${M[@]}" osa-people:lab "$@" ;;
  signin) L=$LAB_HOME/sp-032; ZONE=osa-users; M=(); case $WHO in idris) ZONE=osa-admin ;; omar) ZONE=osa-security; M=(-v "$LAB_HOME/evidence/sp-032:/evidence:ro") ;; esac
    [ ! -f "$KEYS/people/$WHO.pem" ] || M+=(-v "$KEYS/people/$WHO.pem:/me.pem:ro" -v "$KEYS/people/$WHO-key.pem:/me-key.pem:ro")
    [ -n "${OWN:-}" ] || [ ! -d "$L/managed/$WHO" ] || M+=(-v "$L/managed/$WHO:/managed:ro")
    [ -z "${SAFE:-}" ] || [ "$WHO" != idris ] || M+=(-v "$L/safe:/safe:ro")
    [ ! -d "$LAB_HOME/sp-010/phones/$WHO" ] || M+=(-v "$LAB_HOME/sp-010/phones/$WHO:/phone:ro")
    exec "${AT[@]}" --network "$ZONE" -u "$LAB_UID:$LAB_GID" --cap-drop ALL --security-opt no-new-privileges:true --read-only --tmpfs /tmp:mode=1777 -e "WHO=$WHO" -e "WITH=${WITH:-}" \
      -v "$L/lab:/lab:ro" -v "$LAB_HOME/sp-010/devices/$WHO:/device" "${M[@]}" osa-signin:lab "$@" ;;
  api) L=$LAB_HOME/sp-030; ZONE=osa-users; M=()
    case $WHO in
      lea) ZONE=osa-outside; M=(-v "$LAB_HOME/sp-010/devices/lea:/device" -v "$LAB_HOME/sp-010/phones/lea:/phone:ro") ;;
      tom) ZONE=osa-outside; M=(-v "$L/keys/warehouse:/warehouse:ro") ;;
      kit) ZONE=osa-outside; T=$LAB_HOME/sp-010/devices/lea/shop-app/tokens; [ ! -f "$T" ] || M=(-v "$T:/stolen/tokens:ro") ;;   # a copy of what Lea's app sent. The key that goes with it isn't here
      omar) ZONE=osa-security; M=(-v "$LAB_HOME/evidence/sp-030:/evidence:ro" -v "$KEYS/people/omar.pem:/me.pem:ro" -v "$KEYS/people/omar-key.pem:/me-key.pem:ro") ;;
      *) M=(-v "$LAB/ideas:/ideas:ro" -v "$KEYS/people/$WHO.pem:/me.pem:ro" -v "$KEYS/people/$WHO-key.pem:/me-key.pem:ro") ;;
    esac
    exec "${AT[@]}" --network "$ZONE" -u "$LAB_UID:$LAB_GID" --cap-drop ALL --security-opt no-new-privileges:true --read-only --tmpfs /tmp:mode=1777 -e "WHO=$WHO" -v "$L/lab:/lab:ro" "${M[@]}" osa-api:lab "$@" ;;
  work) L=$LAB_HOME/sp-029; ZONE=osa-users; M=(-v "$LAB/ideas:/ideas:ro")
    case $WHO in
      omar) ZONE=osa-security; M=(-v "$LAB_HOME/evidence/sp-029:/evidence:ro") ;;
      mei) ZONE=osa-admin; M+=(-v "$L/safe:/emergency:ro") ;;   # the two emergency keys. A company keeps them in a safe
      kit) ZONE=osa-outside; T=$LAB_HOME/sp-010/devices/ana/cookies; M=(); [ ! -f "$T" ] || M=(-v "$T:/stolen/cookies:ro") ;;   # a copy of Ana's sessions, on another computer
    esac
    [ -z "${AWAY:-}" ] || ZONE=osa-outside
    [ "$WHO" = kit ] || M+=(-v "$KEYS/people/$WHO.pem:/me.pem:ro" -v "$KEYS/people/$WHO-key.pem:/me-key.pem:ro" -v "$LAB_HOME/sp-010/devices/$WHO:/device")
    [ ! -d "$L/managed/$WHO" ] || M+=(-v "$L/managed/$WHO:/managed:ro")
    [ "$WHO" = kit ] || [ ! -d "$LAB_HOME/sp-010/phones/$WHO" ] || M+=(-v "$LAB_HOME/sp-010/phones/$WHO:/phone:ro")
    exec "${AT[@]}" --network "$ZONE" -u "$LAB_UID:$LAB_GID" --cap-drop ALL --security-opt no-new-privileges:true --read-only --tmpfs /tmp:mode=1777 -e "WHO=$WHO" -e "WITH=${WITH:-}" -v "$L/lab:/lab:ro" "${M[@]}" osa-zero:lab "$@" ;;
  monitor|assist) L=$LAB_HOME/sp-031; I=osa-monitor:lab; ZONE=osa-security; M=(-v "$LAB_HOME/evidence/sp-031:/evidence:ro"); [ "$WHO" != mei ] || ZONE=osa-admin; [ "$WHO" != ana ] || beside osa-sp-031-laptop-2-1   # Ana sits at the laptop itself
    [ ! -f "$L/people/$WHO.pem" ] || M+=(-v "$L/people/$WHO.pem:/me.pem:ro" -v "$L/people/$WHO-key.pem:/me-key.pem:ro" -v "$KEYS/people/$WHO.pem:/company.pem:ro" -v "$KEYS/people/$WHO-key.pem:/company-key.pem:ro")
    [ ! -f "$L/ssh/$WHO" ] || M+=(-v "$L/ssh/$WHO:/ssh-key:ro" -v "$L/ssh/passwd-$WHO:/etc/passwd:ro")
    case $WHO in omar|yara) M+=(-v "$L/archive/hunter.key:/hunter.key:ro" -v "$LAB/ideas:/ideas:ro" -e "LAB_NET=$LAB_NET" -v "$L/phones/$WHO:/phone:ro") ;; mei) M+=(-v "$L/phones/mei:/phone:ro") ;; esac
    if [ "$DESK" = assist ]; then I=osa-assist:lab; M+=(-v "$LAB/changes:/changes:ro" -v "$LAB_HOME/evidence/sp-049:/ai-evidence:ro"); case $WHO in paul|grace) M+=(-v "$LAB_HOME/sp-049/phones/$WHO:/phone:ro") ;; esac; fi
    exec "${AT[@]}" --network "$ZONE" -u "$LAB_UID:$LAB_GID" --cap-drop ALL --security-opt no-new-privileges:true --read-only --tmpfs /tmp:mode=1777 -e HOME=/tmp -v "$L/lab:/lab:ro" "${M[@]}" "$I" "$@" ;;
  zones) L=$LAB_HOME/sp-017; ZONE=osa-admin; M=(-v "$LAB/ideas:/ideas:ro"); case $WHO in omar) ZONE=osa-security; M=(-v "$LAB_HOME/evidence/sp-017:/evidence:ro") ;; ines) ZONE=osa-users ;; ana) ZONE=osa-users; M=(-v "$L/secret/ana:/password:ro") ;; esac
    exec "${AT[@]}" --network "$ZONE" -u "$LAB_UID:$LAB_GID" --cap-drop ALL --security-opt no-new-privileges:true --read-only --tmpfs /tmp:mode=1777 -e HOME=/tmp -v "$L/lab:/lab:ro" -v "$LAB_HOME/network/addresses.json:/addresses.json:ro" \
      -v "$KEYS/people/$WHO.pem:/me.pem:ro" -v "$KEYS/people/$WHO-key.pem:/me-key.pem:ro" "${M[@]}" osa-zones:lab "$@" ;;
  cards) L=$LAB_HOME/sp-026; ZONE=osa-admin; M=(-v "$KEYS/people/$WHO.pem:/me.pem:ro" -v "$KEYS/people/$WHO-key.pem:/me-key.pem:ro")
    case $WHO in
      lea) ZONE=osa-outside; M=(-v "$LAB_HOME/sp-008/devices/lea:/device") ;;
      paul) beside osa-sp-026-counter-1; M+=(-v "$L/terminals:/device:ro" -v "$L/first/terminals.pem:/acquirer.pem:ro") ;;   # Paul stands at the till itself
      omar) ZONE=osa-security; M+=(-v "$LAB_HOME/evidence/sp-026/log:/evidence:ro" -v "$L/archive/reader.key:/reader.key:ro") ;;
    esac
    exec "${AT[@]}" --network "$ZONE" -u "$LAB_UID:$LAB_GID" --cap-drop ALL --security-opt no-new-privileges:true --read-only --tmpfs /tmp:mode=1777 -e HOME=/tmp -v "$L/lab:/lab:ro" "${M[@]}" osa-cards:lab "$@" ;;
  dmz) ZONE=osa-admin; M=(); case $WHO in lea) ZONE=osa-outside ;; ana) ZONE=osa-users ;; omar) ZONE=osa-security; M=(-v "$LAB_HOME/evidence/sp-016:/evidence:ro") ;; esac
    exec "${AT[@]}" --network "$ZONE" -u "$LAB_UID:$LAB_GID" --cap-drop ALL --security-opt no-new-privileges:true --read-only --tmpfs /tmp:mode=1777 -e HOME=/tmp -v "$LAB_HOME/sp-016/lab:/lab:ro" -v "$LAB_HOME/network/addresses.json:/addresses.json:ro" \
      -v "$KEYS/people/$WHO.pem:/me.pem:ro" -v "$KEYS/people/$WHO-key.pem:/me-key.pem:ro" "${M[@]}" osa-dmz:lab "$@" ;;
  shop) L=$LAB_HOME/sp-008; ZONE=osa-users; M=(-e PROGRAM=shopfront -e RUNS_AT=https://deployer.osa.test:8443/ -v "$KEYS/people/$WHO.pem:/me.pem:ro" -v "$KEYS/people/$WHO-key.pem:/me-key.pem:ro" -v "$LAB/ideas:/ideas:ro")
    case $WHO in lea|kit) ZONE=osa-outside; M=(-v "$L/devices/$WHO:/device") ;; mei) ZONE=osa-admin; M+=(-v "$L/rules:/rules") ;; omar) ZONE=osa-security; M+=(-v "$LAB_HOME/evidence/sp-008/events:/events:ro") ;; esac
    exec "${AT[@]}" --network "$ZONE" -u "$LAB_UID:$LAB_GID" --cap-drop ALL --security-opt no-new-privileges:true --read-only --tmpfs /tmp:mode=1777 -e HOME=/tmp -v "$L/lab/ca.pem:/lab/ca.pem:ro" "${M[@]}" osa-shop:lab "$@" ;;
  sites) L=$LAB_HOME/sp-074; ZONE=osa-admin; M=(-v "$KEYS/people/$WHO.pem:/keys/me.pem:ro" -v "$KEYS/people/$WHO-key.pem:/keys/me-key.pem:ro")
    case $WHO in lea) ZONE=osa-outside; M=(-v "$L/devices/lea:/device") ;; omar) ZONE=osa-security; M+=(-v "$L/phones/omar:/phone:ro") ;; *-critical) M=(-v "$L/movers/$WHO:/keys:ro") ;; esac
    exec "${AT[@]}" --network "$ZONE" -u "$LAB_UID:$LAB_GID" --cap-drop ALL --security-opt no-new-privileges:true --read-only --tmpfs /tmp:mode=1777 -e HOME=/tmp -v "$L/lab:/lab:ro" "${M[@]}" osa-booking:lab "$@" ;;
  vault) L=$LAB_HOME/sp-056; ZONE=osa-users; M=(); [ ! -d "$L/team/$WHO" ] || M=(-v "$L/team/$WHO:/keys:ro"); [ ! -d "$L/phones/$WHO" ] || M+=(-v "$L/phones/$WHO:/phone:ro"); [ ! -d "$L/shares/$WHO" ] || M+=(-v "$L/shares/$WHO:/part:ro")
    if [ "${SAID[0]:-}" = office ]; then
      [ -z "${ROOM:-}" ] || ZONE=osa-clean
      exec "${AT[@]}" --network "$ZONE" -u "$LAB_UID:$LAB_GID" --cap-drop ALL --security-opt no-new-privileges:true --read-only --tmpfs /tmp:mode=1777 -e "WHO=$WHO" -e "WITH=${WITH:-}" \
        -v "$LAB_HOME/sp-010/lab:/lab:ro" -v "$LAB_HOME/sp-010/devices/$WHO:/device" -v "$LAB_HOME/sp-010/phones/$WHO:/phone:ro" osa-people:lab "$@"
    fi
    case ${SAID[1]:-} in backup|catalogue) ZONE=osa-admin ;; state|points|pull|open|send|close) ZONE=osa-recovery ;; alerts) ZONE=osa-security ;; "") case $WHO in nia|sol) ZONE=osa-recovery ;; mei) ZONE=osa-admin ;; omar) ZONE=osa-security ;; esac ;; *) ZONE=osa-clean ;; esac
    [ -z "${ROOM:-}" ] || ZONE=osa-clean
    exec "${AT[@]}" --network "$ZONE" -u "$LAB_UID:$LAB_GID" --cap-drop ALL --security-opt no-new-privileges:true --read-only --tmpfs /tmp:mode=1777 -e HOME=/tmp -e "WHO=$WHO" -v "$L/lab:/lab:ro" "${M[@]}" osa-recovery:lab "$@" ;;
  app) exec "${AT[@]}" --network osa-apps --tmpfs /run/id:uid=10001,mode=0700 -v osa-identity-socket:/run/spire:ro -v "$KEYS/certs/ca.pem:/lab/ca.pem:ro" osa-service:lab "$@" ;;
  patches) L=$LAB_HOME/sp-038; ZONE=osa-users; M=(); case $WHO in lea) ZONE=osa-outside ;; mei) ZONE=osa-admin ;; omar) ZONE=osa-security ;; esac
    case $WHO in mei|omar) M=(-v "$LAB_HOME/evidence/sp-038:/evidence:ro") ;; esac
    case $WHO in lea|ana) ;; *) M+=(-v "$KEYS/people/$WHO.pem:/me.pem:ro" -v "$KEYS/people/$WHO-key.pem:/me-key.pem:ro") ;; esac
    exec "${AT[@]}" --network "$ZONE" -u "$LAB_UID:$LAB_GID" --cap-drop ALL --security-opt no-new-privileges:true --read-only --tmpfs /tmp:mode=1777 -e HOME=/tmp -v "$L/lab:/lab:ro" "${M[@]}" osa-patch:lab "$@" ;;
  incident) L=$LAB_HOME/sp-036; ZONE=osa-response; M=(-v "$L/team/$WHO/me.pem:/me.pem:ro" -v "$L/team/$WHO/me-key.pem:/me-key.pem:ro")
    case $WHO in omar|noor|grace|june|mei) M+=(-v "$LAB_HOME/evidence/sp-036:/evidence:ro") ;; esac
    case $WHO:${SAID[1]:-} in
      lea:*) ZONE=osa-outside; M=() ;; ana:*|ines:use) ZONE=osa-users; M=(-v "$L/secrets/$WHO:/password:ro") ;; mei:restart|mei:reset|mei:use) ZONE=osa-admin; M=(-v "$L/secrets/mei:/password:ro") ;;
      nils:*) ZONE=osa-admin; M=(-e EVERYDAY=1 -v "$KEYS/people/nils.pem:/me.pem:ro" -v "$KEYS/people/nils-key.pem:/me-key.pem:ro") ;;
    esac
    exec "${AT[@]}" --network "$ZONE" -u "$LAB_UID:$LAB_GID" --cap-drop ALL --security-opt no-new-privileges:true --read-only --tmpfs /tmp:mode=1777 -e HOME=/tmp -e "WHO=$WHO" -v "$L/lab:/lab:ro" "${M[@]}" osa-incident:lab "$@" ;;
  agents) L=$LAB_HOME/sp-047; ZONE=osa-users; M=(); [ "$WHO" != omar ] || { ZONE=osa-security; M=(-v "$LAB_HOME/evidence/sp-047/gateway:/evidence:ro"); }
    exec "${AT[@]}" --network "$ZONE" -u "$LAB_UID:$LAB_GID" --cap-drop ALL --security-opt no-new-privileges:true --read-only --tmpfs /tmp:mode=1777 -e HOME=/tmp -e "WHO=$WHO" -v "$L/lab:/lab:ro" -v "$KEYS/people/$WHO.pem:/me.pem:ro" -v "$KEYS/people/$WHO-key.pem:/me-key.pem:ro" "${M[@]}" osa-agents:lab "$@" ;;
  data) L=$LAB_HOME/sp-062; ZONE=osa-users; M=(); case $WHO:${SAID[1]:-} in omar:*) ZONE=osa-security ;; mei:*|sam:store) ZONE=osa-admin ;; vera:*|tom:*) ZONE=osa-outside ;; esac
    [ "$WHO:${SAID[1]:-}" != sam:store ] || M+=(-v "$L/store/sam.key:/store.key:ro")   # an administrator's account of the store, on the computer for that work
    [ ! -f "$L/says/$WHO.txt" ] || M+=(-v "$L/says/$WHO.txt:/says.txt:ro")   # what this person would answer, by the story of the event
    exec "${AT[@]}" --network "$ZONE" -u "$LAB_UID:$LAB_GID" --cap-drop ALL --security-opt no-new-privileges:true --read-only --tmpfs /tmp:mode=1777 -e HOME=/tmp -e "WHO=$WHO" -v "$L/lab:/lab:ro" -v "$KEYS/people/$WHO.pem:/me.pem:ro" -v "$KEYS/people/$WHO-key.pem:/me-key.pem:ro" "${M[@]}" osa-datacare:lab "$@" ;;
  *) echo "$WHO has no desk in this lab" >&2; exit 1 ;;
esac
