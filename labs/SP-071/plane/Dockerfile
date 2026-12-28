# One image for the workflow, the oversight zone and the critical workstation. It starts from SP-057's, which brings the client for identities.
FROM osa-service:lab
COPY common.py workflow.py oversight.py critical.py /
USER root
RUN ln -s /critical.py /usr/local/bin/critical && chmod 755 /critical.py
USER 10001
CMD ["sh"]
