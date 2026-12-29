# One image for the portal, the API, the gateway, the old application, the program that keeps the settings, and the desks. It starts from SP-010's, which brings the browser with its passkeys.
FROM osa-people:lab
USER root
COPY *.py /
RUN chmod 644 /*.py && chmod 755 /office.py /relay.py /sso.py && ln -sf /sso.py /usr/local/bin/sso
USER 10001
CMD ["python", "-Bu", "/portal.py"]
