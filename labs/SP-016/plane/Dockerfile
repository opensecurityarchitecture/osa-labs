# One image for the mail servers, the web proxy, the name servers, the application, the watch and the desks. It starts from SP-017's, which has the desk's commands for the register.
FROM osa-zones:lab
USER root
RUN apk add --no-cache -q squid unbound postfix curl bind-tools bind-dnssec-tools 2>/dev/null && mkdir -p /run/unbound
COPY *.py *.sh /
RUN chmod 644 /*.py && chmod 755 /start.sh /dmz.py /zones.py /try.py /install.py && ln -sf /dmz.py /usr/local/bin/dmz
USER 10001
