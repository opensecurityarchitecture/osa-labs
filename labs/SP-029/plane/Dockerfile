# One image for the gateway, the decision point, device management, the applications with their connectors, the data, the store of records and the desks. It starts from
# SP-032's, which brings the browser and the sign-in.
FROM osa-signin:lab
USER root
COPY *.py /
RUN chmod 644 /*.py && chmod 755 /office.py /relay.py /sso.py /work.py && ln -sf /work.py /usr/local/bin/work
USER 10001
CMD ["python", "-Bu", "/gateway.py"]
