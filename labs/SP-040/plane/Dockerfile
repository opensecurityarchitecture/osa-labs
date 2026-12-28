# The desk of whoever looks after cryptography: OpenSSL 3.5, which speaks ML-KEM and ML-DSA, and one command.
ARG PYTHON
FROM ${PYTHON}
RUN apk add --no-cache -q openssl
COPY crypto.py /usr/local/bin/crypto
COPY register.json /register.json
RUN chmod 755 /usr/local/bin/crypto
USER 10001
CMD ["sh"]
