#!/bin/sh
# Runs nginx, and loads its settings again when they change and make sense. A faulty file leaves the old settings in place.
until [ -s "/conf/$NAME.conf" ]; do sleep 0.3; done
nginx -c "/conf/$NAME.conf" -g 'daemon off;' & p=$!
trap 'kill $p; exit' TERM INT
was=$(cat "/conf/$NAME.conf" "/served/$NAME"/*.pem | md5sum)
while kill -0 $p 2>/dev/null; do
  sleep 0.5; now=$(cat "/conf/$NAME.conf" "/served/$NAME"/*.pem | md5sum)
  [ "$now" = "$was" ] || { nginx -t -q -c "/conf/$NAME.conf" && kill -HUP $p; was=$now; }
done
