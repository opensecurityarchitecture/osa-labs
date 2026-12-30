# The programs of the AI workspace and the desks. It starts from SP-031's image, which brings the calls between programs, the archive and the command `soc`.
FROM osa-monitor:lab
USER root
COPY *.py /
RUN chmod 644 /*.py && chmod 755 /soc.py /ai.py && ln -s /ai.py /usr/local/bin/ai
USER 10001
