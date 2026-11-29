FROM docker.io/library/postgres:16-alpine
COPY scripts/init-postgres-roles.sh /docker-entrypoint-initdb.d/10-siem-roles.sh
