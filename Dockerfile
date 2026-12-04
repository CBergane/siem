# --- Shared trust layer: no package download through the base image's old pip ---
FROM python:3.12-slim AS trusted-python

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

COPY scripts/bootstrap/ /tmp/siem-bootstrap/
RUN cd /tmp/siem-bootstrap && sha256sum --check SHA256SUMS && \
    python -m pip install --no-index --no-deps ./pip-26.3-py3-none-any.whl && \
    rm -rf /tmp/siem-bootstrap

# Debian authenticates repository metadata/packages with its archive keyring.
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates postgresql-client gcc python3-dev musl-dev libpq-dev curl \
    && update-ca-certificates --fresh \
    && rm -rf /var/lib/apt/lists/*

COPY scripts/verify_build_trust.py /usr/local/bin/verify-build-trust.py
RUN python /usr/local/bin/verify-build-trust.py

# --- Frozen release assets: no Node runtime or Tailwind regeneration required ---
FROM trusted-python AS assets
WORKDIR /app
COPY scripts/validate_css_manifest.py ./scripts/validate_css_manifest.py
COPY scripts/reviewed-css.sha256 ./scripts/reviewed-css.sha256
COPY static ./static
RUN python3 scripts/validate_css_manifest.py && \
    sha256sum --check scripts/reviewed-css.sha256

# --- Application runtime ---
FROM trusted-python AS runtime
WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
RUN python /usr/local/bin/verify-build-trust.py

COPY . .

# Copy the verified static tree without regenerating reviewed CSS.
COPY --from=assets /app/static /app/static

RUN useradd -m -u 1000 appuser && \
    mkdir -p /app/staticfiles /app/media /app/logs && \
    chown -R appuser:appuser /app

USER appuser

EXPOSE 8000
CMD ["gunicorn", "config.wsgi:application", "--bind", "0.0.0.0:8000", "--workers", "4", "--timeout", "120"]
