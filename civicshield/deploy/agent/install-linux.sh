#!/usr/bin/env bash
# CivicShield AVDS agent installer for Linux hosts (systemd).
# Usage (as root):
#   sudo ./install-linux.sh --api https://civicshield.example.com --token avds_enroll_...
#        [--name HOSTNAME] [--group default] [--state-dir /var/lib/civicshield-avds]
#        [--install-dir /opt/civicshield-avds] [--simulate]
# Uninstall:
#   sudo ./install-linux.sh --uninstall
set -euo pipefail

API=""; TOKEN=""; NAME="$(hostname)"; GROUP="default"
STATE_DIR="/var/lib/civicshield-avds"; INSTALL_DIR="/opt/civicshield-avds"
SERVICE_USER="civicshield-avds"; SERVICE_NAME="civicshield-avds"
SIMULATE=""; UNINSTALL=0; SOURCE_DIR=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --api) API="$2"; shift 2 ;;
    --token) TOKEN="$2"; shift 2 ;;
    --name) NAME="$2"; shift 2 ;;
    --group) GROUP="$2"; shift 2 ;;
    --state-dir) STATE_DIR="$2"; shift 2 ;;
    --install-dir) INSTALL_DIR="$2"; shift 2 ;;
    --source-dir) SOURCE_DIR="$2"; shift 2 ;;
    --simulate) SIMULATE="--simulate"; shift ;;
    --uninstall) UNINSTALL=1; shift ;;
    -h|--help) sed -n '2,10p' "$0"; exit 0 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done

if [[ "$(id -u)" -ne 0 ]]; then echo "run as root (sudo)" >&2; exit 1; fi

if [[ "$UNINSTALL" -eq 1 ]]; then
  systemctl disable --now "$SERVICE_NAME" 2>/dev/null || true
  rm -f "/etc/systemd/system/${SERVICE_NAME}.service"
  systemctl daemon-reload || true
  rm -rf "$INSTALL_DIR" "$STATE_DIR"
  id "$SERVICE_USER" >/dev/null 2>&1 && userdel "$SERVICE_USER" 2>/dev/null || true
  echo "CivicShield AVDS agent removed (service, files, state)."
  exit 0
fi

if [[ -z "$API" || -z "$TOKEN" ]]; then
  echo "usage: sudo $0 --api https://HOST[:PORT] --token avds_enroll_... [--name NAME] [--group GROUP]" >&2
  exit 2
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [[ -z "$SOURCE_DIR" ]]; then
  for cand in "$SCRIPT_DIR/../../avds_agent" "$SCRIPT_DIR/avds_agent" "/tmp/avds_agent"; do
    if [[ -d "$cand" ]]; then SOURCE_DIR="$(cd "$cand/.." && pwd)"; break; fi
  done
fi
if [[ -z "$SOURCE_DIR" || ! -d "$SOURCE_DIR/avds_agent" ]]; then
  echo "avds_agent package not found; pass --source-dir <dir containing avds_agent/>" >&2
  exit 2
fi

command -v python3 >/dev/null || { echo "python3 is required" >&2; exit 1; }
if ! id "$SERVICE_USER" >/dev/null 2>&1; then
  useradd --system --home-dir "$STATE_DIR" --shell /usr/sbin/nologin "$SERVICE_USER"
fi
install -d -m 755 "$INSTALL_DIR"
install -d -m 700 -o "$SERVICE_USER" -g "$SERVICE_USER" "$STATE_DIR"
rm -rf "$INSTALL_DIR/avds_agent"
cp -r "$SOURCE_DIR/avds_agent" "$INSTALL_DIR/avds_agent"
chown -R root:root "$INSTALL_DIR/avds_agent"
chmod -R u=rwX,go=rX "$INSTALL_DIR/avds_agent"
if [[ ! -x "$INSTALL_DIR/venv/bin/python" ]]; then
  python3 -m venv "$INSTALL_DIR/venv"
fi
"$INSTALL_DIR/venv/bin/pip" install --quiet --upgrade pip
"$INSTALL_DIR/venv/bin/pip" install --quiet -r "$INSTALL_DIR/avds_agent/requirements.txt"

PY="$INSTALL_DIR/venv/bin/python"
echo "Enrolling agent $NAME with CivicShield at $API ..."
cd "$INSTALL_DIR"
"$PY" -m avds_agent --state-dir "$STATE_DIR" enroll --api "$API" --token "$TOKEN" \
  --name "$NAME" --group "$GROUP" $SIMULATE
chown -R "$SERVICE_USER:$SERVICE_USER" "$STATE_DIR"

cat > "/etc/systemd/system/${SERVICE_NAME}.service" <<UNIT
[Unit]
Description=CivicShield AVDS endpoint agent
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=${SERVICE_USER}
Group=${SERVICE_USER}
WorkingDirectory=${INSTALL_DIR}
ExecStart=${PY} -m avds_agent --state-dir ${STATE_DIR} run --api ${API} ${SIMULATE}
Restart=always
RestartSec=10
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=${STATE_DIR}

[Install]
WantedBy=multi-user.target
UNIT

systemctl daemon-reload
systemctl enable --now "$SERVICE_NAME"
sleep 2
systemctl --no-pager --full status "$SERVICE_NAME" | head -n 12 || true
echo "CivicShield AVDS agent installed and running as service ${SERVICE_NAME}."
echo "State directory: ${STATE_DIR}"
