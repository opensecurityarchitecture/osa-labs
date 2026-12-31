# One image for the machines that are watched, the programs of the monitoring platform and the desks. It starts from SP-057's, which brings the client for identities.
FROM osa-service:lab
USER root
RUN apk add --no-cache -q openssl openssh-server openssh-client doas shadow nftables && adduser -D -s /bin/sh mei && adduser -D -s /bin/sh ana && addgroup mei wheel && sed -i 's/^mei:!/mei:*/; s/^ana:!/ana:*/' /etc/shadow \
 && echo 'permit nopass :wheel' > /etc/doas.conf && echo 'permit nopass ana cmd cat' >> /etc/doas.conf \
 && pip install -q --no-cache-dir --root-user-action=ignore pyyaml==6.0.3
COPY *.py *.sh /
COPY desk-ssh.conf /etc/ssh/ssh_config
RUN chmod 644 /*.py /etc/ssh/ssh_config && chmod 755 /soc.py /machine.sh && ln -s /soc.py /usr/local/bin/soc
USER 10001
