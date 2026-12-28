# A small Linux machine with administrators. The lab starts three of them, one for each tier.
ARG PYTHON
FROM ${PYTHON}
RUN apk add --no-cache -q openssh doas \
  && adduser -D -s /bin/sh admin && adduser -D -s /bin/sh emergency \
  && sed -i -e 's/^\(wheel:[^:]*:[^:]*:\).*/\1admin,emergency/' /etc/group \
  && sed -i -e 's/^\(admin\|emergency\|root\):[^:]*:/\1:*:/' /etc/shadow \
  && echo 'permit nopass :wheel' > /etc/doas.conf && mkdir -p /srv/settings && chown admin /srv/settings
COPY sshd_config /etc/ssh/sshd_config
COPY admins /usr/local/bin/admins
RUN chmod 755 /usr/local/bin/admins
CMD ["/bin/sh", "-c", "exec /usr/sbin/sshd -D -E /log/$HOSTNAME.log"]
