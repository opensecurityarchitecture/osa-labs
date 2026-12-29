# shellcheck shell=sh
# The shop's tables, from the same file its build tests with. The shop's own account can fill them, and can't change their form.
set -e
psql -q -v ON_ERROR_STOP=1 -U postgres -c 'CREATE DATABASE shop'
psql -q -v ON_ERROR_STOP=1 -U postgres shop -f /schema.sql -f - <<'SQL'
INSERT INTO product (name, price) VALUES ('tea', 240), ('coffee', 310), ('honey', 520), ('jam', 380);
CREATE ROLE shop_app NOLOGIN;
GRANT SELECT ON product TO shop_app;
GRANT SELECT, INSERT, UPDATE ON customer, session TO shop_app;
GRANT DELETE ON session TO shop_app;
GRANT SELECT, INSERT ON purchase, comment, picture TO shop_app;
CREATE ROLE keys LOGIN CREATEROLE;
GRANT shop_app TO keys WITH ADMIN OPTION;
GRANT pg_signal_backend TO keys;
CREATE ROLE backup LOGIN;
GRANT pg_read_all_data TO backup;
SQL
