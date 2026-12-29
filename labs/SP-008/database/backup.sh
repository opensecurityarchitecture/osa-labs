# shellcheck shell=sh
# A copy of the shop's data every 15 seconds, in the recovery zone. Sessions stay out of it, so a restore signs nobody in.
umask 077; cp /keys/backup.pem /keys/backup-key.pem /tmp/
echo "the backup is ready"
while :; do
  now=$(date -u +%Y-%m-%dT%H%M%SZ)
  if pg_dump "host=store-db.osa.test dbname=shop user=backup sslmode=verify-full sslrootcert=/lab/ca.pem sslcert=/tmp/backup.pem sslkey=/tmp/backup-key.pem" -Fc --exclude-table-data=session -f "/backups/.$now"; then
    mv "/backups/.$now" "/backups/$now.dump"
  else rm -f "/backups/.$now"; fi
  find /backups -name '*.dump' | sort | head -n -240 | while read -r old; do rm -f "$old"; done
  sleep 15
done
