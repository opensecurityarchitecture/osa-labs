# Two images. The shop's own holds Python, the client for identities and the program around the shop, and no release: that comes signed, from the deployer.
# The other is for the deployer, the stores and the desks. It starts from SP-058's, which can check a signature.
FROM osa-service:lab AS shopfront
USER root
COPY common.py house.py leaked.txt /
RUN chmod 644 /*.py /leaked.txt && rm -f /service.py
USER 10001
CMD ["python", "-Bu", "/house.py"]

FROM osa-supply:lab AS shop
USER root
COPY deploy.py store.py site.py visit.py /
RUN chmod 644 /*.py && chmod 755 /release.py /site.py /visit.py && ln -s /site.py /usr/local/bin/site && ln -s /visit.py /usr/local/bin/visit
USER 10001
CMD ["sh"]
