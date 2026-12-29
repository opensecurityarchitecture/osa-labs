# shellcheck shell=sh
# Starts the edge, and loads its rules again whenever one changes. A rule that nginx can't read changes nothing.
nginx -c /edge/nginx.conf -g 'daemon off;' &
MAIN=$!; trap 'kill -QUIT $MAIN' TERM
last=$(cat /rules/*.conf 2>/dev/null | md5sum); echo "the edge is ready"
while kill -0 $MAIN 2>/dev/null; do
  now=$(cat /rules/*.conf 2>/dev/null | md5sum)
  if [ "$now" != "$last" ]; then last=$now; nginx -q -t -c /edge/nginx.conf && kill -HUP $MAIN && echo "the rules are loaded"; fi
  sleep 1
done
