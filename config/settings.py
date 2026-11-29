"""
Django settings for Firewall Report Center.
"""
import os
from copy import deepcopy
from pathlib import Path
import environ
from django.utils.log import DEFAULT_LOGGING

# Build paths
BASE_DIR = Path(__file__).resolve().parent.parent

# Environment variables
env = environ.Env(
    DEBUG=(bool, False),
    ALLOWED_HOSTS=(list, []),
    SECRET_KEY=(str, 'django-insecure-please-change-in-production'),
)

# Read .env file
environ.Env.read_env(os.path.join(BASE_DIR, '.env'))

# SECURITY WARNING: keep the secret key used in production secret!
SECRET_KEY = env('SECRET_KEY')

# SECURITY WARNING: don't run with debug turned on in production!
DEBUG = env('DEBUG')

ALLOWED_HOSTS = env.list('ALLOWED_HOSTS', default=['localhost', '127.0.0.1'])

# Keep Django's destinations and notification policy; sanitize request diagnostics.
LOGGING = deepcopy(DEFAULT_LOGGING)
LOGGING['filters']['request_diagnostics'] = {
    '()': 'config.django_logging.RequestDiagnosticFilter',
}
LOGGING['loggers']['django.request'] = {'filters': ['request_diagnostics']}
for handler_name in ('console', 'mail_admins'):
    LOGGING['handlers'][handler_name]['filters'].insert(0, 'request_diagnostics')

# Application definition
INSTALLED_APPS = [
    'django.contrib.admin',
    'django.contrib.auth',
    'django.contrib.contenttypes',
    'django.contrib.sessions',
    'django.contrib.messages',
    'django.contrib.staticfiles',
    'django.contrib.sites',
    
    # Third party
    'rest_framework',
    'rest_framework.authtoken',
    'corsheaders',
    'django_extensions',
    'django_filters',
    'django_htmx',
    'allauth',
    'allauth.account',
    'allauth.socialaccount',
    'django_otp',
    'django_otp.plugins.otp_totp',
    'django_celery_beat',
    'django_celery_results',
    
    # Local apps
    'apps.core',
    'apps.organizations',
    'apps.alerts',
    'apps.incidents',
    'apps.users',
    'apps.ingest',
    'apps.logs',
    'apps.dashboard',
    'apps.notifications',
    'apps.intelligence',
]

MIDDLEWARE = [
    'corsheaders.middleware.CorsMiddleware',
    'django.middleware.security.SecurityMiddleware',
    'whitenoise.middleware.WhiteNoiseMiddleware',
    'apps.core.auth_audit.AuthenticationAuditMiddleware',
    'django.contrib.sessions.middleware.SessionMiddleware',
    'django.middleware.common.CommonMiddleware',
    'django.middleware.csrf.CsrfViewMiddleware',
    'django.contrib.auth.middleware.AuthenticationMiddleware',
    'django.contrib.messages.middleware.MessageMiddleware',
    'django.middleware.clickjacking.XFrameOptionsMiddleware',
    'django_htmx.middleware.HtmxMiddleware',
    'allauth.account.middleware.AccountMiddleware',  # <-- DENNA SAKNADE!
    'apps.core.auth_throttle_guard.SharedAuthenticationThrottleMiddleware',
]

# Explicit local activation only; malformed activation/configuration fails closed.
AUTH_THROTTLE_ENABLED = {'false': False, '0': False, 'true': True, '1': True}.get(
    env('AUTH_THROTTLE_ENABLED', default='false').strip().lower())
AUTH_THROTTLE_REDIS_URL = env('AUTH_THROTTLE_REDIS_URL', default='')
AUTH_THROTTLE_HMAC_KEY = env('AUTH_THROTTLE_HMAC_KEY', default='')
AUTH_THROTTLE_NAMESPACE = env('AUTH_THROTTLE_NAMESPACE', default='passwords')

AUTH_AUDIT_ENABLED = env.bool('AUTH_AUDIT_ENABLED', default=False)
LOGGING['handlers']['authentication_audit'] = {
    'class': 'apps.core.auth_audit.AuthenticationAuditHandler',
    'level': 'INFO', 'stream': 'ext://sys.stderr',
}
LOGGING['loggers']['siem.auth_audit'] = {
    'handlers': ['authentication_audit'], 'level': 'INFO', 'propagate': False,
}
LOGGING['handlers']['authentication_audit_warning'] = {
    'class': 'apps.core.auth_audit.AuthenticationAuditWarningHandler',
    'level': 'WARNING', 'stream': 'ext://sys.stderr',
}
LOGGING['loggers']['apps.core.auth_audit'] = {
    'handlers': ['authentication_audit_warning'], 'level': 'WARNING', 'propagate': False,
}

ROOT_URLCONF = 'config.urls'

TEMPLATES = [
    {
        'BACKEND': 'django.template.backends.django.DjangoTemplates',
        'DIRS': [BASE_DIR / 'templates'],
        'APP_DIRS': True,
        'OPTIONS': {
            'context_processors': [
                'django.template.context_processors.debug',
                'django.template.context_processors.request',
                'django.contrib.auth.context_processors.auth',
                'django.contrib.messages.context_processors.messages',
            ],
        },
    },
]

WSGI_APPLICATION = 'config.wsgi.application'

# Database
if 'DB_HOST' in os.environ:
    # Compose selects an identity explicitly; a stale DATABASE_URL cannot override it.
    DATABASES = {'default': {
        'ENGINE': 'django.db.backends.postgresql',
        'HOST': env('DB_HOST'),
        'PORT': env('DB_PORT', default='5432'),
        'NAME': env('DB_NAME'),
        'USER': env('DB_USER'),
        'PASSWORD': env('DB_PASSWORD'),
        'OPTIONS': {'connect_timeout': 5},
    }}
else:
    DATABASES = {'default': env.db('DATABASE_URL', default='sqlite:///db.sqlite3')}

# Independent, explicit opt-in; never substitute the default database for this alias.
AUTH_AUDIT_STORAGE_ENABLED = env.bool('AUTH_AUDIT_STORAGE_ENABLED', default=False)

# Password validation
AUTH_PASSWORD_VALIDATORS = [
    {'NAME': 'django.contrib.auth.password_validation.UserAttributeSimilarityValidator'},
    {'NAME': 'django.contrib.auth.password_validation.MinimumLengthValidator', 'OPTIONS': {'min_length': 10}},
    {'NAME': 'django.contrib.auth.password_validation.CommonPasswordValidator'},
    {'NAME': 'django.contrib.auth.password_validation.NumericPasswordValidator'},
]

# Internationalization
LANGUAGE_CODE = 'en-us'
TIME_ZONE = env('TIME_ZONE', default='Europe/Stockholm')
USE_I18N = True
USE_TZ = True

# Static files (CSS, JavaScript, Images)
STATIC_URL = '/static/'
STATIC_ROOT = BASE_DIR / 'staticfiles'
STATICFILES_DIRS = [BASE_DIR / 'static']  # Tom för nu, lägger till senare
STORAGES = {
    'default': {'BACKEND': 'django.core.files.storage.FileSystemStorage'},
    'staticfiles': {'BACKEND': 'whitenoise.storage.CompressedManifestStaticFilesStorage'},
}

# Media files
MEDIA_URL = '/media/'
MEDIA_ROOT = BASE_DIR / 'media'

# Default primary key field type
DEFAULT_AUTO_FIELD = 'django.db.models.BigAutoField'

# Custom User Model
AUTH_USER_MODEL = 'users.User'

# Sites
SITE_ID = 1

# REST Framework
REST_FRAMEWORK = {
    'DEFAULT_AUTHENTICATION_CLASSES': [
        'rest_framework.authentication.TokenAuthentication',
        'rest_framework.authentication.SessionAuthentication',
    ],
    'DEFAULT_PERMISSION_CLASSES': [
        'rest_framework.permissions.IsAuthenticated',
    ],
    'DEFAULT_PAGINATION_CLASS': 'rest_framework.pagination.PageNumberPagination',
    'PAGE_SIZE': 100,
    'DEFAULT_FILTER_BACKENDS': [
        'django_filters.rest_framework.DjangoFilterBackend',
        'rest_framework.filters.SearchFilter',
        'rest_framework.filters.OrderingFilter',
    ],
}

# CORS
CORS_ALLOWED_ORIGINS = env.list('CORS_ALLOWED_ORIGINS', default=[])
CORS_ALLOW_CREDENTIALS = True

# Security
SECURE_BROWSER_XSS_FILTER = True
SECURE_CONTENT_TYPE_NOSNIFF = True
X_FRAME_OPTIONS = 'DENY'

# Session
SESSION_COOKIE_AGE = 86400
SESSION_COOKIE_HTTPONLY = True
SESSION_ENGINE = 'django.contrib.sessions.backends.db'

CSRF_TRUSTED_ORIGINS = env.list("CSRF_TRUSTED_ORIGINS", default=[])

# Email
EMAIL_BACKEND = env('EMAIL_BACKEND', default='django.core.mail.backends.console.EmailBackend')
DEFAULT_FROM_EMAIL = env('DEFAULT_FROM_EMAIL', default='noreply@firewall-center.local')

# Allauth
ACCOUNT_ADAPTER = 'apps.core.auth_redirects.AccountRedirectAdapter'
ACCOUNT_LOGIN_METHODS = {'email'}
ACCOUNT_SIGNUP_FIELDS = ['email*', 'password1*', 'password2*']
ACCOUNT_EMAIL_VERIFICATION = 'optional'
LOGIN_URL = '/login/' 
LOGIN_REDIRECT_URL = '/dashboard/'
ACCOUNT_LOGOUT_REDIRECT_URL = '/'

# Multi-tenant
BASE_DOMAIN = env('BASE_DOMAIN', default='localhost')
TIER_SERVER_LIMITS = {
    "free": 2,
    "starter": 5,
    "professional": 8,
    "enterprise": 9999,
}

# Feature Flags
ENABLE_IP_INTEL = env.bool('ENABLE_IP_INTEL', default=False)
ENABLE_GEO_LOOKUP = env.bool('ENABLE_GEO_LOOKUP', default=False)
ENABLE_NOTIFICATIONS = env.bool('ENABLE_NOTIFICATIONS', default=True)
ENABLE_EXPORT = env.bool('ENABLE_EXPORT', default=True)

# GeoIP
GEOIP_DB_DIR = BASE_DIR / "geoip"
GEOIP_CITY_DB = GEOIP_DB_DIR / "GeoLite2-City.mmdb"
GEOIP_ASN_DB = GEOIP_DB_DIR / "GeoLite2-ASN.mmdb"


# ==============================================================================
# CELERY CONFIGURATION
# ==============================================================================

CELERY_BROKER_URL = env('CELERY_BROKER_URL', default='redis://redis:6379/0')
CELERY_RESULT_BACKEND = 'django-db'
CELERY_CACHE_BACKEND = 'django-cache'
CELERY_ACCEPT_CONTENT = ['json']
CELERY_TASK_SERIALIZER = 'json'
CELERY_RESULT_SERIALIZER = 'json'
CELERY_TIMEZONE = TIME_ZONE
CELERY_TASK_TRACK_STARTED = True
CELERY_TASK_TIME_LIMIT = 30 * 60  # 30 minutes
CELERY_RESULT_EXTENDED = True

# Celery Beat (scheduled tasks)
CELERY_BEAT_SCHEDULER = 'django_celery_beat.schedulers:DatabaseScheduler'


# ==============================================================================
# ALERTS & WEBHOOKS CONFIGURATION
# ==============================================================================

# Webhook encryption key (CHANGE THIS IN PRODUCTION!)
# Generate new key with: python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
WEBHOOK_ENCRYPTION_KEY = env("WEBHOOK_ENCRYPTION_KEY")

# Rate limits for webhooks (notifications per minute)
SLACK_RATE_LIMIT = 10
DISCORD_RATE_LIMIT = 5
EMAIL_RATE_LIMIT = 20


# ==============================================================================
# CELERY BEAT SCHEDULE
# ==============================================================================

from celery.schedules import crontab

CELERY_BEAT_SCHEDULE = {
    # Evaluate alert rules every 2 minutes
    'evaluate-alert-rules': {
        'task': 'alerts.evaluate_alert_rules',
        'schedule': 120.0,  # Every 2 minutes (in seconds)
        'options': {
            'expires': 60.0,  # Task expires after 60 seconds if not picked up
        }
    },
    'prune-inventory-snapshots': {
        'task': 'logs.prune_inventory_snapshots',
        'schedule': crontab(hour=3, minute=30),
        'args': (30,),
    },
}
