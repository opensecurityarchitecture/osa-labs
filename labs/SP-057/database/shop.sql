-- Made-up customers, a role that may read them, and an account for the key service that may hand that role out.
CREATE DATABASE shop;
\connect shop
CREATE TABLE customer (id int PRIMARY KEY, name text NOT NULL);
INSERT INTO customer SELECT n, 'Customer ' || n FROM generate_series(1, 25) n;
CREATE ROLE records_read NOLOGIN;
GRANT SELECT ON customer TO records_read;
CREATE ROLE keys LOGIN CREATEROLE;
GRANT records_read TO keys WITH ADMIN OPTION;
GRANT pg_signal_backend TO keys;
