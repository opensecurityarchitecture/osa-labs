#!/usr/bin/env bash
# Looks for passwords, keys and tokens in every commit of a repository. A scanner that reads nothing finds nothing, so there are two controls:
# it has to find a made-up key in a repository of its own first, and then say how many commits it read here.
#   GITLEAKS=IMAGE .github/secrets.sh FOLDER
set -euo pipefail
scan() {
  docker run --rm --network none -u "$(id -u):$(id -g)" -e GIT_CONFIG_COUNT=1 -e GIT_CONFIG_KEY_0=safe.directory -e GIT_CONFIG_VALUE_0=/repo -v "$1:/repo:ro" \
    "$GITLEAKS" git /repo --no-banner --no-color --redact --verbose --exit-code 3 2>&1
}
PLANTED=$(mktemp -d "${RUNNER_TEMP:-$HOME}/planted.XXXXXX"); trap 'rm -rf "$PLANTED"' EXIT
git init -q "$PLANTED"
printf 'token = "ghp_%s"\n' "$(head -c 200 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 36)" > "$PLANTED/settings.py"
git -C "$PLANTED" add settings.py
git -C "$PLANTED" -c user.name=lab -c user.email=lab@example.org -c commit.gpgsign=false commit -qm "a made-up key"
code=0; scan "$PLANTED" > /dev/null || code=$?
[ "$code" = 3 ] || { echo "The scanner misses a planted key: it ended with $code"; exit 1; }
code=0; said=$(scan "$1") || code=$?
echo "$said"
read=$(sed -n 's/.* \([0-9]*\) commits scanned.*/\1/p' <<<"$said")
[ "${read:-0}" -gt 0 ] || { echo "The scanner read no commit"; exit 1; }
exit "$code"
