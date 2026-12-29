# One image for the programs of the two sites and for the desks. It leans on no other lab, because each site has to start by itself.
ARG PYTHON
FROM ${PYTHON}
ENV PYTHONDONTWRITEBYTECODE=1
COPY requirements.txt /requirements.txt
RUN apk add --no-cache -q openssl && pip install --no-cache-dir --disable-pip-version-check -q --require-hashes -r /requirements.txt && apk info -v 2>/dev/null | sort | sha256sum | cut -c1-16 > /patches
COPY *.py /
RUN chmod 644 /*.py /patches && chmod 755 /desk.py /stay.py && ln -s /desk.py /usr/local/bin/failover && ln -s /stay.py /usr/local/bin/stay
USER 10001
CMD ["sh"]
