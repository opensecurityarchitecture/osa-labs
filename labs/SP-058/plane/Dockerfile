# One image for the intake, the signer, the till and the desks. It starts from SP-057's, which brings the client for identities.
# `lab up` puts cosign and trivy beside this file, from the downloads that `lab install` checked.
FROM osa-service:lab
USER root
COPY cosign trivy /usr/local/bin/
COPY common.py intake.py signer.py till.py release.py /
RUN chmod 644 /*.py && chmod 755 /usr/local/bin/cosign /usr/local/bin/trivy /release.py && ln -s /release.py /usr/local/bin/release
USER 10001
CMD ["sh"]
