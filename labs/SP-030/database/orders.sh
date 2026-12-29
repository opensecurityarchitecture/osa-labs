# shellcheck shell=sh
# The tables from the same file that the build tests with, two products and a few orders. The API's account reads and fills them. It owns nothing.
set -e
psql -q -v ON_ERROR_STOP=1 -U postgres -c 'CREATE ROLE orders LOGIN' -c 'CREATE DATABASE orders'
psql -q -v ON_ERROR_STOP=1 -U postgres orders -f /schema.sql -f - <<'SQL'
REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO orders;
GRANT SELECT ON product TO orders;
GRANT SELECT, INSERT, UPDATE ON purchase, used TO orders;
GRANT INSERT ON picture TO orders;
INSERT INTO product VALUES ('tea', 240), ('coffee', 310), ('honey', 520);
INSERT INTO purchase (customer, product, quantity, total, deliver_to) SELECT (ARRAY['lea', 'milo'])[1 + n % 2], 'tea', 1, 240, (ARRAY['Lea', 'Milo'])[1 + n % 2] FROM generate_series(1, 240) n;
SQL
