#!/usr/bin/env bash
# ==============================================================================
# ATHENA Honeypot - nftables Egress Firewall
#
# Restricts outbound network traffic for the unprivileged honeypot service user
# so it can reach ONLY:
#   - 127.0.0.1:8000 (athena_gateway)
#   - 127.0.0.1:8001 (athena_backend)
# All other outbound traffic (including external IPs, DNS, and other local
# ports) is dropped and logged.
#
# USAGE (run manually as root on the deployment host; NOT executed by tests):
#   1. Create dedicated unprivileged user if not present:
#        sudo useradd --system --no-create-home --shell /usr/sbin/nologin athena-honeypot
#   2. Apply rules:
#        sudo HONEYPOT_USER=athena-honeypot bash deploy/egress-firewall.sh apply
#   3. Verify active rules:
#        sudo nft list table inet athena_honeypot_egress
#   4. Remove rules:
#        sudo bash deploy/egress-firewall.sh remove
# ==============================================================================
set -euo pipefail

ACTION="${1:-apply}"
HONEYPOT_USER="${HONEYPOT_USER:-athena-honeypot}"
GATEWAY_PORT="${GATEWAY_PORT:-8000}"
BACKEND_PORT="${BACKEND_PORT:-8001}"
TABLE_NAME="athena_honeypot_egress"

if [[ "$(id -u)" -ne 0 ]]; then
  echo "ERROR: This script must be run as root (e.g. sudo $0 $ACTION)." >&2
  exit 1
fi

if ! command -v nft >/dev/null 2>&1; then
  echo "ERROR: 'nft' (nftables) is not installed." >&2
  exit 1
fi

if [[ "$ACTION" == "remove" ]]; then
  nft delete table inet "$TABLE_NAME" 2>/dev/null || true
  echo "Removed nftables table inet $TABLE_NAME"
  exit 0
fi

if [[ "$ACTION" != "apply" ]]; then
  echo "Usage: $0 [apply|remove]" >&2
  exit 2
fi

HONEYPOT_UID="$(id -u "$HONEYPOT_USER")"

nft -f - <<EOF
table inet $TABLE_NAME
delete table inet $TABLE_NAME

table inet $TABLE_NAME {
    chain output {
        type filter hook output priority 0; policy accept;

        # Scope strictly to the unprivileged honeypot service UID
        meta skuid != $HONEYPOT_UID accept

        # Allow replies to already-established inbound decoy sessions
        ct state established,related accept

        # Allow loopback outbound ONLY to ATHENA gateway (8000) and backend (8001)
        oifname "lo" ip daddr 127.0.0.1 tcp dport { $GATEWAY_PORT, $BACKEND_PORT } ct state new accept

        # Block and log every other outbound attempt by the honeypot user
        counter log prefix "athena-honeypot-egress-drop: " drop
    }
}
EOF

echo "Applied nftables egress firewall for user '$HONEYPOT_USER' (uid=$HONEYPOT_UID)."
echo "Allowed outbound destinations: 127.0.0.1:$GATEWAY_PORT, 127.0.0.1:$BACKEND_PORT only."
