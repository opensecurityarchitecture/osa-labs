ARG PYTHON
FROM ${PYTHON}
# The small tools that several labs use are here, below every program, so that a change to a program needs no download
RUN apk add --no-cache -q openssl nftables curl bind-tools bind-dnssec-tools
RUN pip install --no-cache-dir --disable-pip-version-check -q pg8000==1.31.8
# The client that asks the agent on this machine for the service's identity
COPY --from=ghcr.io/spiffe/spire-agent:1.17.0@sha256:c4d41fa99d607d9dfc9c176fc461bbdf4afc980252a15958bb666ba477ac5221 /opt/spire/bin/spire-agent /usr/local/bin/spire-agent
COPY service.py /service.py
USER 10001
CMD ["python", "-u", "/service.py"]
