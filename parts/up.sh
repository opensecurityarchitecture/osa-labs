# shellcheck shell=bash
# What a lab's up.sh uses: the build of its images, and accounts in its store. Source this file with HERE, the lab's own folder, and L, its place on this machine.
# Our programs change often and packages seldom, so a product such as Squid gets an image without a program of ours. A change to a program then needs no download.
built() { local out; out=$(docker build -q --build-arg "PYTHON=$LAB_PYTHON" "$@" 2>&1) || { echo "$out" | tail -5; exit 1; }; }
image() { # name, more files: the shared parts, and then the lab's programs beside them
  local file; rm -rf "$L/build"; mkdir -p "$L/build"; cp "$ROOT"/parts/{common,s3}.py "${@:2}" "$L/build/"
  for file in "$HERE"/plane/*; do [ -d "$file" ] || cp "$file" "$L/build/"; done   # Python leaves a folder there when a test has read one of the programs
  built -t "osa-$1:lab" "$L/build"; }
product() { # squid, postfix or unbound, from the packages of the Alpine that every image here starts from
  built --build-arg "PRODUCT=$1" -t "osa-$1:lab" "$ROOT/parts/product"; }
account() { # container, name, key, role: an account in a lab's S3 store. The store says nothing when it has made one, and "already exists" when it was there
  local said
  for _ in $(seq 40); do
    # shellcheck disable=SC2016  # the container has these values, and this shell doesn't
    said=$(docker exec "$1" sh -c 'versitygw admin --access "$ROOT_ACCESS_KEY" --secret "$ROOT_SECRET_KEY" --region lab --allow-insecure --endpoint-url https://127.0.0.1:8443 create-user --access "$1" --secret "$2" --role "$3" 2>&1' sh "$2" "$3" "${4:-user}" </dev/null) && return 0
    [[ $said != *"already exists"* ]] || return 0; sleep 0.5
  done
  echo "the store $1 has no account for $2: $said"; exit 1; }
