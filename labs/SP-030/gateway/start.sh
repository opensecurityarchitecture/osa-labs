# shellcheck shell=sh
# Starts the gateway once it has a contract and an identity, and loads them again whenever one changes, its own files included. A contract that nginx can't read changes nothing.
until [ -s /kept/openapi.json ] && [ -s /kept/svid.pem ] && [ -s /kept/denied.json ]; do sleep 0.5; done
print() { cat /kept/openapi.json /kept/svid.pem /kept/svid-key.pem /gateway/gateway.js /gateway/nginx.conf | md5sum; }
last=$(print)
nginx -c /gateway/nginx.conf -g 'daemon off;' &
MAIN=$!; trap 'kill -QUIT $MAIN' TERM; echo "the gateway is ready"
while kill -0 $MAIN 2>/dev/null; do
  now=$(print)
  if [ "$now" != "$last" ]; then last=$now; nginx -q -t -c /gateway/nginx.conf && kill -HUP $MAIN && echo "loaded again"; fi
  sleep 1
done
