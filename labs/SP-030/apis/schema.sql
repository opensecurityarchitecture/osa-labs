-- The tables of the orders API. Its own account can read and fill them, and can't change their form.
CREATE TABLE product (name text PRIMARY KEY, price int NOT NULL);
CREATE TABLE purchase (id int GENERATED ALWAYS AS IDENTITY PRIMARY KEY, customer text NOT NULL, product text NOT NULL REFERENCES product, quantity int NOT NULL CHECK (quantity BETWEEN 1 AND 10), total int NOT NULL,
                       state text NOT NULL DEFAULT 'new', deliver_to text NOT NULL, note text, parcel text, margin int NOT NULL DEFAULT 12);
CREATE TABLE picture (purchase int NOT NULL REFERENCES purchase, data bytea NOT NULL);
CREATE TABLE used (who text, operation text, day date, times int NOT NULL DEFAULT 1, PRIMARY KEY (who, operation, day));
