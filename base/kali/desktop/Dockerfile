# The same workstation with a desktop: XFCE, a terminal and Firefox from Kali's packages, shown by TigerVNC.
FROM osa-kali:lab
USER root
RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
      tigervnc-standalone-server tigervnc-tools xfce4 xfce4-terminal firefox-esr dbus-x11 fonts-dejavu-core \
    && rm -rf /var/lib/apt/lists/*
# Kit gets the number of whoever runs the lab, who can then open the screen's file.
ARG OWNER=1000
RUN usermod -o -u "$OWNER" kit
COPY start.sh /usr/local/bin/desktop
# The lab has no internet, so Firefox opens on an empty page and calls nobody.
COPY policies.json /etc/firefox/policies/policies.json
COPY xfce4-desktop.xml /etc/xdg/xfce4/xfconf/xfce-perchannel-xml/xfce4-desktop.xml
USER kit
ENTRYPOINT ["sh", "/usr/local/bin/desktop"]
