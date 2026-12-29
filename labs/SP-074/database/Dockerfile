# PostgreSQL with Patroni, which follows the lease, and etcd, which holds it. The Python packages are pinned by checksum in requirements.txt.
ARG POSTGRES
FROM ${POSTGRES}
ARG LAB_UID LAB_GID
COPY requirements.txt /requirements.txt
RUN apk add --no-cache -q python3 openssl && apk add --no-cache -q --virtual .build py3-pip py3-setuptools py3-wheel \
 && pip install -q --no-cache-dir --no-compile --require-hashes --no-build-isolation --root-user-action=ignore --break-system-packages -r /requirements.txt \
 && apk del -q .build && mkdir -p /data && chown "$LAB_UID:$LAB_GID" /data && chmod 700 /data \
 && { getent passwd "$LAB_UID" >/dev/null || echo "lab:x:$LAB_UID:$LAB_GID::/tmp:/bin/sh" >> /etc/passwd; }
COPY etcd /usr/local/bin/
COPY *.py *.sh patroni.yml /
RUN chmod 644 /*.py /patroni.yml && chmod 755 /*.sh /usr/local/bin/etcd
ENTRYPOINT []
CMD ["sh", "/start.sh"]
