# One image for the backup agents, the backup server, the vault, the rebuild pipeline, the gate and the desks.
ARG PYTHON
FROM ${PYTHON}
USER root
RUN apk add --no-cache -q openssl restic clamav-scanner postgresql18-client nftables
COPY *.py /
RUN chmod 644 /*.py && chmod 755 /desk.py && ln -s /desk.py /usr/local/bin/vault
USER 10001
ENV PYTHONDONTWRITEBYTECODE=1
