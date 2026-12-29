#!/usr/bin/env bash
# An ordinary day: Mei works on the server, Ana looks at a file of the laptop, Omar reads the queue and searches the archive. Nothing here should set off a rule.
# usage: normal.sh <seconds>
end=$((SECONDS + ${1:-600})); good=0; all=0; cd "$ROOT" || exit 1
while [ $SECONDS -lt $end ]; do
  IN=SP-031 ./lab as mei ssh billing.osa.test 'doas ls /var/log; uptime' </dev/null >/dev/null 2>&1 && good=$((good + 1))
  IN=SP-031 ./lab as ana ssh laptop-2.osa.test 'doas cat /etc/hosts' </dev/null >/dev/null 2>&1 && good=$((good + 1))
  IN=SP-031 ./lab as omar soc hunt 'Accepted publickey' </dev/null >/dev/null 2>&1 && good=$((good + 1))
  all=$((all + 3)); sleep 10
done
echo "$good of $all ordinary acts worked"
