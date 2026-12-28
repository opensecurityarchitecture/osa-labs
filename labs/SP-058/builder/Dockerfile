# A build machine. It runs one job and stops, and starts again with nothing left of the last one.
ARG PYTHON
FROM gitea/runner:6.2.1@sha256:f3e37ce8e3ff473b096e132353accffe95474de69dece3713576c60d4d93dffc AS runner
FROM ${PYTHON}
RUN apk add --no-cache -q git curl tar su-exec && adduser -D -u 10003 build
COPY --from=runner /usr/local/bin/gitea-runner /usr/local/bin/gitea-runner
COPY pip.conf /etc/pip.conf
COPY hand-in.py /usr/local/bin/hand-in
COPY config.yaml start.sh /
ENTRYPOINT ["sh", "/start.sh"]
