# shellcheck shell=sh
# One table. The vault's own account can add a card, read one and delete one, and can't change a row or the table.
set -e
psql -q -v ON_ERROR_STOP=1 -U postgres -c 'CREATE DATABASE vault'
psql -q -v ON_ERROR_STOP=1 -U postgres vault <<'SQL'
CREATE TABLE card (token text PRIMARY KEY, sealed text NOT NULL, last4 text NOT NULL CHECK (length(last4) = 4), added timestamptz NOT NULL DEFAULT now(), keep_until timestamptz NOT NULL);
CREATE ROLE vault_app NOLOGIN;
GRANT SELECT, INSERT, DELETE ON card TO vault_app;
CREATE ROLE keys LOGIN CREATEROLE;
GRANT vault_app TO keys WITH ADMIN OPTION;
GRANT pg_signal_backend TO keys;
SQL
