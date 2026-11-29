# Firewall & Intrusion Report Center

Multi-tenant SaaS för centraliserad logganalys från HAProxy, Nginx, CrowdSec, Fail2ban.

## Stack
- **Backend**: Django 5 + Python 3.12 + DRF
- **Frontend**: HTMX + Tailwind CSS + Lucide icons
- **Database**: PostgreSQL 16
- **Cache/Queue**: Redis + Celery
- **Containers**: Podman + podman-compose
- **Observability**: Prometheus metrics + Sentry

## Snabbstart

```bash
# 1. Konfigurera environment utan att skriva över en befintlig .env
# Följ docs/LOCAL_DEVELOPMENT.md för säker initiering och Podman machine-alternativ.

# 2. Validera och bygg
export WEB_PORT=8000
make config
make build

# 3. Starta databaser, kör migrations och samla statiska filer
podman-compose -p siem -f podman-compose.yaml up -d postgres redis
podman-compose -p siem -f podman-compose.yaml --profile tools run -T --rm migrate
podman-compose -p siem -f podman-compose.yaml run -T --rm --no-deps web python manage.py database_access check
podman-compose -p siem -f podman-compose.yaml run -T --rm web python manage.py collectstatic --noinput
make up
make check
make superuser

# 4. Kör konfigurationstester; Django-databastester kräver separat disponibel testägare
python3 scripts/test_compose_roles.py
# Se docs/POSTGRES_ROLES.md för PostgreSQL-tester och behörighetsgränser.

# 5. Öppna http://localhost:8000
```

Se [Local development baseline](docs/LOCAL_DEVELOPMENT.md) för testresultat,
kända begränsningar och körning med en remote Podman machine.
Det lokala projektet `siem` använder port 8000; verifieringsprojektet
`siem-phase0` använder port 18080 och separata volymer.

Nuvarande incidentlivscykel har verifierats med autentiserade HTTP-anrop,
oberoende PostgreSQL-anslutningar och nya autentiserade GET-anrop i en isolerad
PostgreSQL 16.15-miljö med begränsad runtime-inloggning. Status, version,
auditaktiviteter, aktörsrelationer och obligatoriska förklaringar sparades korrekt.
Den äldre browser-sessionens avvikelse är fortfarande oförklarad; hela den
historiska testsviten kördes inte om i denna verifiering.

Produktionsgodkännande återstår. Standard-Compose använder separata bootstrap-,
migrations- och runtime-inloggningar enligt [PostgreSQL-roller](docs/POSTGRES_ROLES.md).
Befintliga databasvolymer kräver separat godkänd anpassning; statisk lagring och
CSS-paketering behöver separat granskning. Historiska UI-planer och granskningar bevaras utanför
release-trädet i arkiv `siem-first-cleanup-archive-20261105-7bc96384`.

## Makefile kommandon

```bash
make dev          # Starta utvecklingsserver
make up           # Starta alla containers
make down         # Stoppa containers
make migrate      # Kör Django migrations
make superuser    # Skapa superuser
make seed         # Lägg in demo-data
make shell        # Django shell
make test         # Kräver separat disponibel testdatabas/testägare, inte normal runtime
make lint         # Linting (ruff/black)
make logs         # Visa container logs
make clean        # Rensa containers och volumes
```

## Arkitektur

```
┌─────────────┐     ┌──────────────┐     ┌─────────────┐
│  Firewalls  │────▶│ Nginx/Traefik│────▶│   Django    │
│HAProxy/etc  │     │ Reverse Proxy│     │   Web App   │
└─────────────┘     └──────────────┘     └──────┬──────┘
                                                  │
                    ┌─────────────────────────────┼────────┐
                    │                             │        │
              ┌─────▼─────┐              ┌───────▼──┐  ┌──▼──────┐
              │ PostgreSQL│              │  Redis   │  │ Celery  │
              │     DB    │              │  Cache   │  │ Workers │
              └───────────┘              └──────────┘  └─────────┘
```

## Endpoints

### API Ingest
- `POST /api/v1/ingest/haproxy/` - HAProxy logs
- `POST /api/v1/ingest/nginx/` - Nginx logs
- `POST /api/v1/ingest/crowdsec/` - CrowdSec decisions
- `POST /api/v1/ingest/fail2ban/` - Fail2ban events

### Dashboard
- `GET /dashboard/` - Main dashboard
- `GET /dashboard/api/timeline/` - Event timeline data
- `GET /dashboard/api/geographic/` - Geographic data

### Incidents
- `GET /incidents/` - Incident list
- `GET /incidents/<uuid>/` - Incident detail and audit history
- `POST /incidents/<uuid>/assignment/` - Authorized assignment changes
- `POST /incidents/<uuid>/notes/` - Append investigation notes
- `POST /incidents/<uuid>/lifecycle/` - Versioned lifecycle transitions

Incidenter skapas från alert-historik. Livscykeländringar och förklaringar sparas
som auditaktiviteter; alert-acknowledgment är en separat åtgärd.

### Auth
- `GET /login/` - Application login
- `GET /accounts/signup/` - Account signup; does not create an organization

TOTP-plugin finns installerad, men `/accounts/2fa/` är ingen konfigurerad
setup-route och obligatorisk MFA är inte införd för Django Admin.

## Multi-tenancy

Åtkomst till säkerhetsdata styrs av aktiva organisationsmedlemskap. Ett explicit
`?org=<UUID eller slug>` valideras mot användarens medlemskap; wildcard-subdomäner
är inte en implementerad mekanism för tenant-val eller behörighet.

Django Admin och organisationsinställningar har separata dokumenterade policyer.
Se [tenant- och behörighetsregler](docs/TENANCY.md).

## Säkerhet

- `X-Frame-Options` och content-type-skydd är konfigurerade. Produktionspolicy för
  CSP, HSTS, HTTPS och säkra cookies återstår; preview-isolering/CSP är ingen
  global produktionskonfiguration.
- Organisationsbunden ingest kräver API-nyckel och agent-HMAC. Rate limiting per
  organisation/API-token är inte implementerat som en generell ingest-kontroll.
- ✅ API-nycklar krypteras (Fernet)
- ✅ Input validation & schema
- ✅ Tenant isolation tests
- TOTP-plugin installerad; obligatorisk MFA och admin-policy behöver separat granskning.
- ✅ RBAC (Owner/Admin/Analyst/ReadOnly)

## Development

```bash
# Installera dependencies lokalt (för IDE)
python -m venv venv
source venv/bin/activate
pip install -r requirements.txt

# Kör tester
make test

# Format kod
make format

# Lint
make lint
```

## Cloudflare Setup

Valfri proxy/DNS-konfiguration; den ersätter inte applikationens medlemskapskontroller
eller separat granskning av produktionsmiljön.

1. Lägg till din domän i Cloudflare
2. Skapa wildcard DNS record: `*.example.com` → server IP
3. SSL/TLS: Full (strict)
4. Page Rules:
   - Cache Level: Standard för `/static/*`
   - Always Use HTTPS
5. Firewall: Rate limiting rules

## Deployment

En granskad produktionskonfiguration och driftsättningsguide återstår.
Se [lokal utveckling](docs/LOCAL_DEVELOPMENT.md),
[tenant- och behörighetsregler](docs/TENANCY.md) och
[incidenternas persistens, migrationer och databasbehörigheter](docs/incidents-persistence-slice-a-review.md)
för nuvarande förutsättningar och begränsningar.

## Licens

Proprietary - All rights reserved
