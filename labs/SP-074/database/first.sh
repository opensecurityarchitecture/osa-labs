#!/bin/sh
# Runs once, on the first leader: the tables, and three accounts that come in with a certificate.
set -eu
psql -q -v ON_ERROR_STOP=1 -h /tmp -U postgres postgres <<'SQL'
create role app login;
create role keeper login replication;
create database bookings owner keeper;
SQL
psql -q -v ON_ERROR_STOP=1 -h /tmp -U postgres bookings <<'SQL'
grant execute on function pg_switch_wal() to keeper;
set role keeper;
create schema if not exists public;
create table customers (name text primary key, salt text not null, hash text not null);
create sequence numbers;
create table bookings (ref text primary key, lease int not null, customer text not null, nights int not null, price int not null, note text not null, request text unique not null, paid boolean not null default false, at timestamptz not null default now());
create table example (name text primary key, what text not null);
insert into example select 'row ' || n, 'a table to delete and to bring back' from generate_series(1, 100) n;
grant select on customers, example to app;
grant select, insert, update on bookings to app;
grant usage on sequence numbers to app;
reset role;
SQL
psql -q -v ON_ERROR_STOP=1 -h /tmp -U postgres bookings < /first/customers.sql
