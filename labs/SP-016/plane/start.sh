#!/bin/sh
# Starts one server of the DMZ from its settings. The addresses come from the lab's own list, since LAB_NET may change them.
set -eu
at() { awk -v name="$1.osa.test" '$2 == name {print $1}' /etc/hosts; }
net() { at "$1" | sed 's/[0-9]*$/0\/24/'; }
case $1 in
  mail) cp "/servers/$2.cf" /etc/postfix/main.cf; mkdir -p /mail; chown 10001:10001 /mail; [ "$2" = mailbox ] || rm -rf /mail
    : >> /log/mail.log; chmod 644 /log/mail.log; echo "$2 is ready"; exec postfix start-fg ;;
  squid) mkdir -p /run/squid; /usr/lib/squid/security_file_certgen -c -s /run/squid/certs -M 4MB >/dev/null
    sed -e "s#RESOLVER#$(at resolver)#" -e "s#USERS#$(net laptop-1)#" -e "s#SERVER#$(at enquiries)#" /servers/squid.conf > /tmp/squid.conf
    echo "web-proxy is ready"; exec squid -N -f /tmp/squid.conf ;;
  names) sed -e "s#OURS#$(at resolver | cut -d. -f1-2).0.0/16#" -e "s#INTERNET#$(at internet)#" "/servers/$2.conf" > /tmp/unbound.conf
    echo "$2 is ready"; exec unbound -d -c /tmp/unbound.conf ;;
esac
