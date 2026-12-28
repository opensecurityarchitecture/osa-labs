#!/bin/sh
# Kit's screen is a file in Kit's home, so no port opens for it.
set -eu
umask 077
cd "$HOME"
tigervncpasswd -f < .screen/word > .screen/password; rm .screen/word
Xtigervnc :1 -rfbport -1 -rfbunixpath "$HOME/.screen/vnc" -rfbunixmode 0600 -SecurityTypes VncAuth -PasswordFile "$HOME/.screen/password" -geometry 1440x900 -depth 24 -nolisten tcp -desktop "Kit's workstation" &
export DISPLAY=:1; until [ -S .screen/vnc ]; do sleep 0.2; done
exec dbus-launch --exit-with-session startxfce4
