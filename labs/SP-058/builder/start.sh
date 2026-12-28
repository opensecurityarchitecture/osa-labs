#!/bin/sh
# Root joins the build service with a token that the job can't read. The job then runs as somebody else, once.
set -eu
cd /work
until gitea-runner --config /config.yaml register --no-interactive --ephemeral --instance https://code.lab.test:8444 --name "clean-$(cat /proc/sys/kernel/random/uuid)" \
  --labels clean:host --token "$(cat /token/registration)" >/work/join.log 2>&1; do sleep 2; done
rm -f /work/join.log; chown -R build /work
export HOME=/work
exec su-exec build gitea-runner --config /config.yaml daemon --once
