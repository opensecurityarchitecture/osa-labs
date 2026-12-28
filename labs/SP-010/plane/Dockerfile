# One image for the HR system, the people service, the applications, the watch, the partner and the desks. It starts from SP-057's, which brings the client for identities.
FROM osa-service:lab
USER root
RUN apk add --no-cache -q openssl
COPY *.py apps.json /
RUN chmod 644 /*.py /apps.json && chmod 755 /office.py /relay.py && ln -s /office.py /usr/local/bin/office && ln -s /relay.py /usr/local/bin/relay
USER 10001
CMD ["python", "-Bu", "/app.py"]
