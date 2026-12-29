# One image for the programs of the payment lab and its desks. It starts from SP-008's, which has the client for identities and a customer's browser for a terminal.
FROM osa-shop:lab
USER root
RUN apk add --no-cache -q openssl
COPY *.py /
RUN chmod 644 /*.py && chmod 755 /pci.py /visit.py && ln -s /pci.py /usr/local/bin/pci
USER 10001
CMD ["sh"]
