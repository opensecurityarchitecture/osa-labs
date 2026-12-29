# One image for the policy manager, the firewall's program, the records, the ledger, the plain machines and the desks. It starts from SP-057's, which brings the client for identities.
FROM osa-service:lab
USER root
RUN apk add --no-cache -q openssl nftables
COPY *.py /
RUN chmod 644 /*.py && for tool in zones try install visit; do chmod 755 /$tool.py && ln -s /$tool.py /usr/local/bin/$tool; done && mv /usr/local/bin/visit /usr/local/bin/ledger
USER 10001
