# One product in an image of its own, as Alpine packs it. The lab brings its settings.
ARG PYTHON
FROM ${PYTHON}
ARG PRODUCT
RUN apk add --no-cache -q ${PRODUCT} && mkdir -p /run/unbound
USER 10001
