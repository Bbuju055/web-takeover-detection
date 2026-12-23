CREATE TABLE products(id serial primary key, name text, price int);
INSERT INTO products(name,price) SELECT 'item '||g, g FROM generate_series(1,50) g;
CREATE TABLE customers(id serial primary key, email text, card_last4 text);
INSERT INTO customers(email,card_last4) SELECT 'user'||g||'@example.test', lpad(g::text,4,'0') FROM generate_series(1,500) g;
