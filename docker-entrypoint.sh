#!/bin/sh
set -e
# Hosts such as Render / Railway / Fly tell the container which port to listen on via $PORT.
PORT="${PORT:-8080}"
sed -ri "s/Listen 80/Listen ${PORT}/" /etc/apache2/ports.conf
sed -ri "s/<VirtualHost \*:80>/<VirtualHost *:${PORT}>/" /etc/apache2/sites-available/000-default.conf
# Fail early with a readable message if the essentials are missing.
for v in DATABASE_URL APP_KEY; do
  eval "val=\${$v:-}"
  [ -n "$val" ] || { echo "ERROR: environment variable $v is not set" >&2; exit 1; }
done
exec "$@"
