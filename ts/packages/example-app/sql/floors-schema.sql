-- The adopter's schema for examples/floors.demesne. Applied as superuser BEFORE
-- generated/floors/policies.sql.

CREATE SCHEMA IF NOT EXISTS auth;

CREATE TABLE docs (
  id        text PRIMARY KEY,
  estate_id text NOT NULL,
  owner_id  text,
  shared_id text
);

CREATE TABLE doc_follows (
  child_id  text NOT NULL,
  parent_id text NOT NULL
);

CREATE ROLE authenticated NOLOGIN;
GRANT USAGE ON SCHEMA public TO authenticated;
GRANT USAGE ON SCHEMA auth TO authenticated;
GRANT SELECT, UPDATE ON docs TO authenticated;
