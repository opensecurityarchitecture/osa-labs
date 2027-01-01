# One image for the response team's rooms, the company's sign-in and servers, and the desks.
ARG PYTHON
FROM ${PYTHON}
USER root
RUN apk add --no-cache -q openssl nftables e2fsprogs e2fsprogs-extra sleuthkit && apk info -v 2>/dev/null | sort > /packages.txt
COPY *.py /
RUN chmod 644 /*.py && chmod 755 /desk.py && ln -s /desk.py /usr/local/bin/incident
USER 10001
ENV PYTHONDONTWRITEBYTECODE=1
