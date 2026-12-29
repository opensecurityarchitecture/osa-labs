CREATE TABLE customer (id integer PRIMARY KEY GENERATED ALWAYS AS IDENTITY, name text UNIQUE NOT NULL, password text NOT NULL, second text NOT NULL, failed integer NOT NULL, wait_until bigint NOT NULL, last_code bigint);
CREATE TABLE session (id text PRIMARY KEY, customer integer NOT NULL REFERENCES customer, started bigint NOT NULL, seen bigint NOT NULL);
CREATE TABLE product (id integer PRIMARY KEY GENERATED ALWAYS AS IDENTITY, name text NOT NULL, price integer NOT NULL);
CREATE TABLE purchase (id integer PRIMARY KEY GENERATED ALWAYS AS IDENTITY, customer integer NOT NULL REFERENCES customer, what text NOT NULL, total integer NOT NULL);
CREATE TABLE comment (id integer PRIMARY KEY GENERATED ALWAYS AS IDENTITY, customer integer NOT NULL REFERENCES customer, said text NOT NULL);
CREATE TABLE picture (name text PRIMARY KEY, customer integer NOT NULL REFERENCES customer);
