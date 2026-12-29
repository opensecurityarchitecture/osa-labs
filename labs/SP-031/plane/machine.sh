#!/bin/sh
# A machine that is watched: a system log, SSH for its users, and the agent that the isolation controls talk to.
mkdir -p /run/sshd /var/log/machine; touch /var/log/machine/messages
[ -f /state/host_key ] || ssh-keygen -q -t ed25519 -N '' -f /state/host_key
syslogd -O /var/log/machine/messages -s 2000 -b 2
/usr/sbin/sshd -h /state/host_key -o "AuthorizedKeysFile /access/%u" -o StrictModes=no -o PasswordAuthentication=no -o PermitRootLogin=no -o LogLevel=INFO -o Banner=/etc/notice -o PrintMotd=no
exec python -Bu /machine.py
