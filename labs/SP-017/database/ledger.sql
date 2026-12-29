CREATE ROLE ledger LOGIN;
CREATE DATABASE ledger;
\connect ledger
REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO ledger;
CREATE TABLE entries (day date, what text, amount numeric(10,2));
INSERT INTO entries SELECT date '2026-12-01' + n, 'Entry ' || n, 100 + n FROM generate_series(1, 12) n;
GRANT SELECT, INSERT ON entries TO ledger;
