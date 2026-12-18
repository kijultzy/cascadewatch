#!/usr/bin/env bash
set -euo pipefail

APP_NAME="cascadewatch"
APP_USER="cascadewatch"
INSTALL_DIR="/opt/${APP_NAME}"
DATA_DIR="/var/lib/${APP_NAME}"
ENV_DIR="/etc/${APP_NAME}"
ENV_FILE="${ENV_DIR}/${APP_NAME}.env"

DOMAIN="${DOMAIN:-}"
APP_PORT="${APP_PORT:-8090}"
INSTALL_PROXY="${INSTALL_PROXY:-nginx}"

if [[ "${EUID}" -ne 0 ]]; then
  echo "Please run as root (e.g., sudo DOMAIN=radar.example.com bash deploy/install-vps.sh)" >&2
  exit 1
fi

if [[ -z "${DOMAIN}" ]]; then
  echo "Usage: sudo DOMAIN=radar.example.com [APP_PORT=8090] [INSTALL_PROXY=nginx|none] bash deploy/install-vps.sh" >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

echo "[1/6] Ensuring system user '${APP_USER}' exists..."
if ! id -u "${APP_USER}" >/dev/null 2>&1; then
  useradd --system --no-create-home --shell /usr/sbin/nologin "${APP_USER}"
fi

echo "[2/6] Installing application files into ${INSTALL_DIR}..."
mkdir -p "${INSTALL_DIR}" "${DATA_DIR}" "${ENV_DIR}"
if command -v rsync >/dev/null 2>&1; then
  rsync -a --delete \
    --exclude '.git' \
    --exclude '*.db*' \
    --exclude '.env' \
    --exclude '.env.*' \
    --exclude '__pycache__' \
    "${REPO_ROOT}/src" "${REPO_ROOT}/static" "${REPO_ROOT}/deploy" "${INSTALL_DIR}/"
else
  rm -rf "${INSTALL_DIR}/src" "${INSTALL_DIR}/static" "${INSTALL_DIR}/deploy"
  cp -R "${REPO_ROOT}/src" "${REPO_ROOT}/static" "${REPO_ROOT}/deploy" "${INSTALL_DIR}/"
fi
chown -R "${APP_USER}:${APP_USER}" "${INSTALL_DIR}" "${DATA_DIR}"
chmod 750 "${DATA_DIR}"

echo "[3/6] Writing environment file ${ENV_FILE}..."
if [[ ! -f "${ENV_FILE}" ]]; then
  GENERATED_TOKEN="$(openssl rand -hex 32)"
  cat > "${ENV_FILE}" <<EOF
HOST=127.0.0.1
PORT=${APP_PORT}
DB_PATH=${DATA_DIR}/cascadewatch.db
POLL_INTERVAL_SEC=120
RETENTION_DAYS=30
MAX_SSE_CLIENTS=100
RATE_LIMIT_REQUESTS=120
RATE_LIMIT_WINDOW_SEC=60
TRUST_PROXY=true
ADMIN_TOKEN=${GENERATED_TOKEN}
EOF
else
  if grep -q '^PORT=' "${ENV_FILE}"; then
    sed -i "s/^PORT=.*/PORT=${APP_PORT}/" "${ENV_FILE}"
  else
    echo "PORT=${APP_PORT}" >> "${ENV_FILE}"
  fi
fi
chmod 600 "${ENV_FILE}"
chown root:"${APP_USER}" "${ENV_FILE}"

echo "[4/6] Installing systemd unit..."
cp "${SCRIPT_DIR}/cascadewatch.service" "/etc/systemd/system/${APP_NAME}.service"
systemctl daemon-reload
systemctl enable "${APP_NAME}.service"
systemctl restart "${APP_NAME}.service"

if [[ "${INSTALL_PROXY}" == "nginx" ]]; then
  echo "[5/6] Configuring Nginx site for ${DOMAIN} (non-destructive)..."
  NGINX_AVAIL="/etc/nginx/sites-available/${APP_NAME}.conf"
  NGINX_ENAB="/etc/nginx/sites-enabled/${APP_NAME}.conf"
  sed -e "s/__DOMAIN__/${DOMAIN}/g" -e "s/__PORT__/${APP_PORT}/g" \
    "${SCRIPT_DIR}/nginx.conf" > "${NGINX_AVAIL}"
  ln -sf "${NGINX_AVAIL}" "${NGINX_ENAB}"
  nginx -t
  systemctl reload nginx
else
  echo "[5/6] Skipping Nginx configuration (INSTALL_PROXY=${INSTALL_PROXY})."
fi

echo "[6/6] Done. Service status:"
systemctl --no-pager --lines=5 status "${APP_NAME}.service" || true
echo ""
echo "Activate HTTPS with Certbot:"
echo "  sudo certbot --nginx -d \"${DOMAIN}\""
