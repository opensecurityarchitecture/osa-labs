#!/usr/bin/env bash
# Installs the container runtime from Ubuntu's packages, then downloads the pinned tools and images.
set -uo pipefail
TOOLS=$ROOT/labs/${1:?}/tools.txt; D=$LAB_HOME/dl; B=$LAB_HOME/bin; mkdir -p "$D" "$B"; bad=0
if ! command -v docker >/dev/null; then
  sudo apt-get update -qq && sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends docker.io docker-compose-v2 >/dev/null || exit 1
  sudo usermod -aG docker "$USER"; echo "Docker is installed. Sign in again so that your account can use it, then run lab install once more."; exit 3
fi
printf 'fs.inotify.max_user_watches = 524288\nfs.inotify.max_user_instances = 512\n' | sudo tee /etc/sysctl.d/90-osa-labs.conf >/dev/null; sudo sysctl -q --system >/dev/null 2>&1
# A lab on the lab network names the few tools it needs in tools.txt. Docker fetches its images, pinned the same way, when the lab starts.
WANTED=.; [ ! -f "$TOOLS" ] || WANTED=" ($(paste -sd'|' "$TOOLS"))[. ]"
fetch() { # checksum, file, address
  [ -f "$D/$2" ] && echo "$1  $D/$2" | sha256sum -c --status && return 0
  curl -fsSL --retry 3 -o "$D/$2" "$3" && echo "$1  $D/$2" | sha256sum -c --status && return 0
  rm -f "$D/$2"; echo "refused $2: it doesn't match its pinned checksum, or didn't arrive"; return 1; }
while read -r sum file url; do fetch "$sum" "$file" "$url" & done < <(grep -v '^#' "$ROOT/base/downloads.txt" | grep -E "$WANTED"); for j in $(jobs -p); do wait "$j" || bad=1; done
[ $bad = 0 ] || exit 1
if [ -f "$TOOLS" ]; then while read -r t; do if [ -f "$D/$t.tar.gz" ]; then tar -xzf "$D/$t.tar.gz" -C "$B" "$t" 2>/dev/null || tar -xzf "$D/$t.tar.gz" -C "$B" --strip-components=1 --wildcards "*/$t"; else install -m755 "$D/$t" "$B/$t"; fi || exit 1; done < "$TOOLS"; [ ! -s "$TOOLS" ] || echo "installed: $(paste -sd' ' "$TOOLS")"; exit 0; fi
for t in kind kubectl cosign; do install -m755 "$D/$t" "$B/$t"; done
for t in istioctl flux trivy kube-linter; do tar -xzf "$D/$t.tar.gz" -C "$B" $t; done
mkdir -p "$LAB_HOME/kube-bench" && tar -xzf "$D/kube-bench.tar.gz" -C "$LAB_HOME/kube-bench"
pull() { ref=$1; tag=${ref%@*}; name=${tag%:*}; docker pull -q "$name@${ref#*@}" >/dev/null && docker tag "$name@${ref#*@}" "$tag" || { echo "refused $tag"; return 1; }; }
export -f pull; grep -v '^#' "$ROOT/base/images.txt" | xargs -P4 -I{} bash -c 'pull {}' || exit 1
for i in pilot proxyv2 install-cni; do cosign verify --key "$D/istio-key.pub" docker.io/istio/$i:1.32.2-distroless >/dev/null 2>&1 && echo "Istio's signature is good on $i" || { echo "Istio's signature is NOT good on $i"; exit 1; }; done
# The cluster checks Istio's signature on the proxy of every new workload, and has no way out to fetch it. So image and signature are kept here, for the lab's own registry
P=$(grep '^istio/proxyv2:' "$ROOT/base/images.txt"); P=${P#*@}
[ -f "$D/istio-proxy/blobs/sha256/${P#*:}" ] || { rm -rf "$D/istio-proxy" "$D/istio-proxy.new"; cosign save --dir "$D/istio-proxy.new" "docker.io/istio/proxyv2@$P" >/dev/null 2>&1 && mv "$D/istio-proxy.new" "$D/istio-proxy" || { echo "refused Istio's proxy with its signature: it didn't arrive"; exit 1; }; }
echo "installed: $(grep -vc '^#' "$ROOT/base/downloads.txt") files and $(grep -vc '^#' "$ROOT/base/images.txt") images"
