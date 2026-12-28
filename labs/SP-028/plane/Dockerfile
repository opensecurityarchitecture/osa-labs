# SP-058's image with this lab's programs. `openssl` checks a job's statement in production.
FROM osa-supply:lab
USER root
RUN command -v openssl >/dev/null || apk add --no-cache -q openssl
COPY gate.py tokens.py production.py archive.py pipeline.py roles.json /
RUN chmod 644 /gate.py /tokens.py /production.py /archive.py /roles.json && chmod 755 /pipeline.py && ln -s /pipeline.py /usr/local/bin/pipeline
USER 10001
