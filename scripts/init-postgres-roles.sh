#!/bin/sh
set -eu

# The official entrypoint calls this only while initializing an empty PGDATA.
[ "$POSTGRES_USER" = siem_bootstrap ] || { echo 'Unexpected bootstrap identity' >&2; exit 1; }
case "$POSTGRES_DB" in postgres|template0|template1) echo 'Use a dedicated application database' >&2; exit 1;; esac
: "${POSTGRES_MIGRATOR_PASSWORD:?Missing migrator password}"
: "${POSTGRES_RUNTIME_PASSWORD:?Missing runtime password}"
: "${POSTGRES_PASSWORD:?Missing bootstrap password}"
if [ "$POSTGRES_PASSWORD" = "$POSTGRES_MIGRATOR_PASSWORD" ] ||
   [ "$POSTGRES_PASSWORD" = "$POSTGRES_RUNTIME_PASSWORD" ] ||
   [ "$POSTGRES_MIGRATOR_PASSWORD" = "$POSTGRES_RUNTIME_PASSWORD" ]; then
    echo 'Use three independent database passwords' >&2
    exit 1
fi

psql -X --no-password --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" --set ON_ERROR_STOP=1 <<'SQL'
\getenv db POSTGRES_DB
\getenv migrator_password POSTGRES_MIGRATOR_PASSWORD
\getenv runtime_password POSTGRES_RUNTIME_PASSWORD
SELECT EXISTS (SELECT FROM pg_roles WHERE rolname IN ('siem_migrator','siem_app_runtime'))
    OR EXISTS (SELECT FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
               WHERE n.nspname='public') AS already_initialized \gset
\if :already_initialized
    \echo 'Refusing to reprovision existing roles or schema objects; separate adoption approval required.'
    DO $$ BEGIN RAISE EXCEPTION 'Existing state: provisioning refused'; END $$;
\endif
BEGIN;
CREATE ROLE siem_migrator LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD :'migrator_password';
CREATE ROLE siem_app_runtime LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD :'runtime_password';
ALTER DATABASE :"db" OWNER TO siem_migrator;
REVOKE ALL ON DATABASE :"db" FROM PUBLIC;
GRANT CONNECT ON DATABASE :"db" TO siem_migrator, siem_app_runtime;
ALTER SCHEMA public OWNER TO siem_migrator;
REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO siem_app_runtime;
COMMIT;
SQL
