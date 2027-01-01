# One image for the orders API, the programs around the gateway, the supplier and the desks. It starts from SP-032's, which brings the browser and the sign-in.
FROM osa-signin:lab
USER root
COPY *.py /
RUN chmod 644 /*.py && chmod 755 /office.py /relay.py /sso.py /api.py && ln -sf /api.py /usr/local/bin/api
USER 10001
CMD ["python", "-Bu", "/service.py"]
