#!/bin/sh
# Starts Patroni, and Patroni starts PostgreSQL. South never counts as one of the two that confirm a booking.
set -eu
umask 077
nosync=false; [ "$NAME" != south ] || nosync=true
sed -e "s/^name: NAME/name: $NAME/" -e "s/HOST/bookings-db-$NAME.osa.test/" -e "s/PASSWORD/$(cat /keys/patroni.key)/" -e "s/NOSYNC/$nosync/" /patroni.yml > /tmp/patroni.yml
exec patroni /tmp/patroni.yml
