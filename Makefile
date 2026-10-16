COMPOSE ?= podman-compose -p siem -f podman-compose.yaml

.PHONY: help up down restart build config check migrate superuser seed shell test lint format logs clean dev env-check

help:
	@echo "Firewall Report Center - Makefile commands"
	@echo ""
	@echo "  make up          - Start all containers"
	@echo "  make down        - Stop all containers"
	@echo "  make restart     - Restart all containers"
	@echo "  make build       - Build containers"
	@echo "  make config      - Validate Compose without printing environment values"
	@echo "  make check       - Run Django system checks"
	@echo "  make migrate     - Run Django migrations"
	@echo "  make superuser   - Create Django superuser"
	@echo "  make seed        - Load demo data"
	@echo "  make shell       - Django shell"
	@echo "  make test        - Run tests"
	@echo "  make lint        - Run linters"
	@echo "  make format      - Format code"
	@echo "  make logs        - Show container logs"
	@echo "  make clean       - Remove containers and volumes"
	@echo "  make dev         - Start development server"
	@echo "  make env-check   - Audit .env against .env.example"

up:
	$(COMPOSE) up -d
	@echo "First startup: run make migrate and make collectstatic. See docs/LOCAL_DEVELOPMENT.md for the project and URL."

down:
	$(COMPOSE) down

restart: down up

build:
	$(COMPOSE) build

config:
	$(COMPOSE) config -q

check:
	$(COMPOSE) exec -T web python manage.py check

migrate:
	$(COMPOSE) exec -T web python manage.py migrate --noinput

makemigrations:
	$(COMPOSE) exec web python manage.py makemigrations

superuser:
	$(COMPOSE) exec web python manage.py createsuperuser

seed:
	$(COMPOSE) exec web python manage.py seed_data

shell:
	$(COMPOSE) exec web python manage.py shell

test:
	$(COMPOSE) exec -T web python manage.py test --noinput

lint:
	$(COMPOSE) exec web ruff check .
	$(COMPOSE) exec web black --check .

format:
	$(COMPOSE) exec web black .
	$(COMPOSE) exec web ruff check --fix .

logs:
	$(COMPOSE) logs -f

logs-web:
	$(COMPOSE) logs -f web

logs-worker:
	$(COMPOSE) logs -f celery-worker

clean:
	$(COMPOSE) down -v
	@echo "All containers and volumes removed"

dev:
	$(COMPOSE) up web

collectstatic:
	$(COMPOSE) exec -T web python manage.py collectstatic --noinput

env-check:
	python3 scripts/env_audit.py

# Local development without containers
local-install:
	python -m venv venv
	./venv/bin/pip install -r requirements.txt

local-dev:
	./venv/bin/python manage.py runserver 0.0.0.0:8000

# Database operations
db-backup:
	$(COMPOSE) exec postgres pg_dump -U firewall_user firewall_db > backup_$$(date +%Y%m%d_%H%M%S).sql

db-restore:
	@read -p "Enter backup file: " backup; \
	$(COMPOSE) exec -T postgres psql -U firewall_user firewall_db < $$backup
