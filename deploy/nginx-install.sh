#!/bin/sh
# Wire the labs into nginx under dalungjayafit.cloud/{labs,lab1,lab2,lab3}/.
# Safe + idempotent: backs up the site config, validates with `nginx -t`, and
# rolls back automatically if validation fails (so the gym site can't break).
set -e
SNIP=/etc/nginx/snippets/owasp-labs.conf
SITE=/etc/nginx/sites-enabled/default
BAK=/root/nginx-default.bak-owasp

mkdir -p /etc/nginx/snippets
cp /home/deploy/owasp-labs/deploy/owasp-labs.conf "$SNIP"

if grep -q 'owasp-labs.conf' "$SITE"; then
  echo "include already present in $SITE (skipping edit)"
else
  cp "$SITE" "$BAK"
  # Insert the include just before the gym's `location /site/` block, inside the
  # dalungjayafit.cloud :443 server block.
  awk '!d && /location \/site\/ \{/ {print "\tinclude snippets/owasp-labs.conf;"; d=1} {print}' \
    "$SITE" > /tmp/nginx.new
  cp /tmp/nginx.new "$SITE"
  echo "include inserted into $SITE"
fi

if nginx -t; then
  systemctl reload nginx
  echo NGINX_OK
else
  echo "nginx -t FAILED -- rolling back"
  [ -f "$BAK" ] && cp "$BAK" "$SITE"
  nginx -t && systemctl reload nginx || true
  exit 1
fi
