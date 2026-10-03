#!/bin/sh
# Enable HTTP Basic Auth on the lab paths. Run as root:
#   sh enable-basicauth.sh <username> <password>
set -e
USER="$1"; PASS="$2"
SNIP=/etc/nginx/snippets/owasp-labs.conf
HTPASS=/etc/nginx/.htpasswd-labs

cp /home/deploy/owasp-labs/deploy/owasp-labs.conf "$SNIP"

# Create/overwrite the password file with an apr1 hash (nginx-compatible).
HASH=$(openssl passwd -apr1 "$PASS")
printf '%s:%s\n' "$USER" "$HASH" > "$HTPASS"
chown root:www-data "$HTPASS" 2>/dev/null || true
chmod 640 "$HTPASS"

if nginx -t; then
  systemctl reload nginx
  echo BASICAUTH_OK
else
  echo NGINX_TEST_FAILED
  exit 1
fi
