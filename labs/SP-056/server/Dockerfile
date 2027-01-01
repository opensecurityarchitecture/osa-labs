# The image of a server in the clean room. It starts empty, and waits for its signed parts.
ARG PYTHON
FROM ${PYTHON}
USER root
RUN apk add --no-cache -q openssl && ln -s /code/apps.json /apps.json
COPY boot.py /boot.py
COPY spire-agent /usr/local/bin/spire-agent
RUN chmod 644 /boot.py && chmod 755 /usr/local/bin/spire-agent
USER 10001
ENV PYTHONDONTWRITEBYTECODE=1
CMD ["python", "-Bu", "/boot.py"]
