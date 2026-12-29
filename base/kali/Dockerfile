# Kit's workstation: Kali's own image, with a dozen tools from Kali's packages. It stands outside the lab, on the zone that plays the internet.
FROM kalilinux/kali-last-release@sha256:aaeb751d91ccbba8a2b721a4647608fd01ec50f6472a82f2a7401b40d700fcb0
RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
      nmap ffuf sqlmap hydra curl jq netcat-openbsd openssh-client python3 bind9-dnsutils iputils-ping iproute2 \
    && rm -rf /var/lib/apt/lists/*
# Kali starts nmap with raw network access, which this workstation doesn't have. Ordinary connections find open ports as well.
RUN printf '#!/bin/sh\nexec /usr/lib/nmap/nmap --unprivileged "$@"\n' > /usr/local/bin/nmap && chmod 755 /usr/local/bin/nmap && setcap -r /usr/lib/nmap/nmap
RUN useradd -m -u 10002 kit
USER kit
WORKDIR /home/kit
ENV PS1="kit@outside:\w\$ "
