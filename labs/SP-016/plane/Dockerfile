# One image for the application, the watch and the desks. Postfix, Squid and Unbound have images of their own. It starts from SP-017's, which has the desk's commands for the register.
FROM osa-zones:lab
USER root
COPY *.py /
RUN chmod 644 /*.py && chmod 755 /dmz.py /zones.py /try.py /install.py && ln -sf /dmz.py /usr/local/bin/dmz
USER 10001
