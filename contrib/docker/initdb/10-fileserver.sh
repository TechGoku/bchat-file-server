#!/bin/sh
# Runs once, when the postgres container creates its database for the first time (it is mounted
# into /docker-entrypoint-initdb.d by docker-compose.yml; scripts there do not run again once the
# data volume exists).  $POSTGRES_USER, which is a superuser, is only used here, to set up:
#
#   bchat_owner       owns the tables and the trigger functions; cannot log in
#   bchat_fileserver  what the file server connects as: it may read and write the file data and
#                     nothing else, and it is not a superuser
#
# The schema is the repository's schema.pgsql, mounted at /schema.pgsql.
: "${BCHAT_DB_PASSWORD:?BCHAT_DB_PASSWORD is not set}"

psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" \
    -v dbname="$POSTGRES_DB" -v app_password="$BCHAT_DB_PASSWORD" <<'EOSQL'
CREATE ROLE bchat_owner NOLOGIN;
CREATE ROLE bchat_fileserver LOGIN PASSWORD :'app_password';
GRANT CREATE ON SCHEMA public TO bchat_owner;

SET ROLE bchat_owner;
\i /schema.pgsql
RESET ROLE;

GRANT CONNECT ON DATABASE :"dbname" TO bchat_fileserver;
GRANT USAGE ON SCHEMA public TO bchat_fileserver;
GRANT SELECT, INSERT, UPDATE, DELETE ON files TO bchat_fileserver;
GRANT SELECT, UPDATE ON release_versions TO bchat_fileserver;
GRANT SELECT ON storage_usage TO bchat_fileserver;
EOSQL
