#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
psql --no-psqlrc --quiet --set ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" <<'SQL'
\set migration_password `cat /run/secrets/migration_password`
\set runtime_password `cat /run/secrets/runtime_password`
CREATE ROLE rusty_migrate LOGIN NOINHERIT PASSWORD :'migration_password';
CREATE ROLE rusty_app LOGIN NOINHERIT PASSWORD :'runtime_password';
REVOKE ALL ON DATABASE rusty_fluxer FROM PUBLIC;
GRANT CONNECT ON DATABASE rusty_fluxer TO rusty_migrate, rusty_app;
REVOKE ALL ON SCHEMA public FROM PUBLIC;
CREATE SCHEMA rusty AUTHORIZATION rusty_migrate;
CREATE SCHEMA rusty_migrations AUTHORIZATION rusty_migrate;
GRANT USAGE ON SCHEMA rusty, rusty_migrations TO rusty_app;
ALTER DEFAULT PRIVILEGES FOR ROLE rusty_migrate IN SCHEMA rusty
  GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO rusty_app;
ALTER DEFAULT PRIVILEGES FOR ROLE rusty_migrate IN SCHEMA rusty_migrations
  GRANT SELECT ON TABLES TO rusty_app;
SQL
