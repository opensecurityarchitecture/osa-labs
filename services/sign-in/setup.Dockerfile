# The setup signs its statements with the openssl command, which the Python image doesn't have
ARG BASE
FROM ${BASE}
RUN apk add --no-cache openssl
