# One image for the patch service, the findings platform, the systems, the scanner, the filter and the desks. It starts from SP-057's, which brings the client for identities. Alpine's own package tool is in it already.
FROM osa-service:lab
USER root
COPY *.py /
RUN chmod 644 /*.py && chmod 755 /patches.py && ln -s /patches.py /usr/local/bin/patches
USER 10001
