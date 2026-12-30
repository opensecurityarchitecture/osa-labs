#!/bin/sh
# The door of the rebuilt sign-in service, with the settings that came out of the vault.
until [ -f /server/go ]; do sleep 1; done
run=$(cat /server/go); me=$$; (while [ "$(cat /server/go 2>/dev/null)" = "$run" ]; do sleep 1; done; kill -TERM $me) &
exec nginx -c /server/conf/door.conf -g 'daemon off;'
