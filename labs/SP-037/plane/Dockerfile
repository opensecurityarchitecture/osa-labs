# One image for the request service, the broker, the recording store and the desks. It starts from SP-057's, which brings the client for identities.
FROM osa-service:lab
USER root
RUN apk add --no-cache -q openssh
COPY common.py access.py recordings.py session.py scan.py desk.py /
COPY broker.conf /etc/broker/sshd_config
RUN echo open > /etc/broker/principals && chmod 644 /*.py /etc/broker/* && chmod 755 /desk.py && ln -s /desk.py /usr/local/bin/access
USER 10001
CMD ["sh"]
