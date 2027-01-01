# One image for the programs of SP-062 and the desks.
ARG PYTHON
FROM ${PYTHON}
USER root
COPY *.py /
RUN chmod 644 /*.py && chmod 755 /desk.py && ln -s /desk.py /usr/local/bin/data
USER 10001
ENV PYTHONDONTWRITEBYTECODE=1
