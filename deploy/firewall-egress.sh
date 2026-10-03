#!/bin/sh
# Contain compromised lab containers at the host firewall.
#
# Two directions to cover:
#   1. Container -> forwarded destinations (metadata, LAN, internet): DOCKER-USER chain.
#   2. Container -> the host itself (gateway IP, host services on 0.0.0.0 such as
#      ssh, nginx, and the internal wa-server/CMS on 3001/4100): the INPUT chain —
#      DOCKER-USER does NOT see these because they are not forwarded.
#
# Inbound to the loopback-published lab ports uses docker-proxy and is preserved
# (we accept ESTABLISHED,RELATED). The labs' own 127.0.0.1 (intended A10 SSRF
# target) is loopback inside the container and never traverses these chains.
#
# Run as root. Idempotent. Re-applied on boot by owasp-lab-firewall.service.
set -e
TAG=owasp-lab-egress

# ── helper: delete our previous rules in a chain (idempotent) ────────────────
clean() {
  iptables -S "$1" 2>/dev/null | grep -- "--comment $TAG" | sed 's/^-A/-D/' | \
    while read -r rule; do
      # shellcheck disable=SC2086
      iptables $rule 2>/dev/null || true
    done
}

clean DOCKER-USER
clean INPUT

# ── 1. forwarded egress: block sensitive destinations ────────────────────────
for net in 169.254.169.254/32 169.254.0.0/16 10.0.0.0/8 172.16.0.0/12 \
           192.168.0.0/16 202.155.13.68/32; do
  iptables -I DOCKER-USER -d "$net" -m comment --comment "$TAG" -j DROP
done

# ── 2. container -> host: allow replies, drop new connections from docker ifaces
# Inserted at the top of INPUT (order after inserts: ACCEPT established, then DROPs).
iptables -I INPUT -i br+     -m conntrack --ctstate NEW -m comment --comment "$TAG" -j DROP
iptables -I INPUT -i docker0 -m conntrack --ctstate NEW -m comment --comment "$TAG" -j DROP
iptables -I INPUT -m conntrack --ctstate ESTABLISHED,RELATED -m comment --comment "$TAG" -j ACCEPT

echo "owasp-lab containment applied."
echo "DOCKER-USER:"; iptables -S DOCKER-USER | grep "$TAG"
echo "INPUT:";       iptables -S INPUT | grep "$TAG"
