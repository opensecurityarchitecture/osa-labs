# One image for the session manager, the gateway, the tool servers, the sandboxes and the desks.
ARG PYTHON
FROM ${PYTHON}
USER root
RUN apk add --no-cache -q openssl
COPY *.py /
RUN chmod 644 /*.py && chmod 755 /agents.py && ln -s /agents.py /usr/local/bin/agents
USER 10001
ENV PYTHONDONTWRITEBYTECODE=1
