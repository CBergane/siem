#!/bin/sh
set -eu
python manage.py database_access check
exec "$@"
