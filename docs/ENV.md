# Environment Baseline

This project expects configuration via `.env` aligned with `.env.example`.

## Critical variables
- `SECRET_KEY`, `DEBUG`, `ALLOWED_HOSTS`
- `WEBHOOK_ENCRYPTION_KEY` (Fernet key)
- `POSTGRES_DB`, `POSTGRES_PASSWORD` (bootstrap provisioning only)
- `POSTGRES_MIGRATOR_PASSWORD` (explicit migration process only)
- `POSTGRES_RUNTIME_PASSWORD` (web, worker and beat only)
- Compose supplies fixed role names with `DB_HOST`, `DB_NAME`, `DB_USER`,
  `DB_PASSWORD`; these take precedence over `DATABASE_URL` without URL encoding
- `DATABASE_URL` for Python processes outside Compose when `DB_HOST` is absent
  (defaults to SQLite; incidents require PostgreSQL 16)
- `TIME_ZONE`, `BASE_DOMAIN`, `EMAIL_BACKEND`, `DEFAULT_FROM_EMAIL`

## Forbidden placeholder values
The audit fails any value matching (case-insensitive, underscores or hyphens ignored): `CHANGE_ME`, `changeme`, `password`, `1234`.

## Permissions
Keep secrets readable only to you: run `chmod 600 .env`. The audit warns on looser permissions.

## Audit script
- Run: `python scripts/env_audit.py`
- Exit codes: `0` OK, `2` warnings (e.g., file permissions), `3` errors (missing keys, empty/unsafe values, or missing files).

## Dev flow (local)
See [Local development baseline](LOCAL_DEVELOPMENT.md) for safe environment
initialization, first-start commands, validation results and remote Podman notes.
On an initialized database: `make up` → `make check`. Use `make migrate` and
`make collectstatic` explicitly after relevant changes.
See [PostgreSQL roles](POSTGRES_ROLES.md) for the fresh initialization sequence,
grant reconciliation, runtime readiness and separately approved volume adoption.

Dev note: nginx is disabled in `podman-compose.yaml`, access the app at `http://localhost:8000`.
Note: For production, keep migrations/collectstatic explicit or use a dedicated prod compose file if you want auto-run steps.
