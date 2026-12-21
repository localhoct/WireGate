#!/usr/bin/env sh
set -eu
cd "$(dirname "$0")"

if ! command -v docker >/dev/null 2>&1; then
  echo "Docker is required. Install Docker Engine and the Compose plugin first." >&2
  exit 1
fi
if ! docker compose version >/dev/null 2>&1; then
  echo "Docker Compose plugin is required (docker compose)." >&2
  exit 1
fi

mkdir -p data
chmod 700 data
uid=$(id -u)
gid=$(id -g)
if [ "$uid" -eq 0 ]; then
  uid=10001
  gid=10001
  chown -R "$uid:$gid" data
fi
if [ ! -f .env ]; then
  cat > .env <<EOF
PUID=$uid
PGID=$gid
PANEL_BIND=127.0.0.1
  PANEL_PORT=18080
PANEL_SECURE_COOKIE=0
EOF
  chmod 600 .env
fi

admin_password=""
if [ ! -f data/.admin-initialized ]; then
  if [ ! -f data/initial-admin-password ]; then
    admin_password=$(od -An -N24 -tx1 /dev/urandom | tr -d ' \n')
    umask 077
    printf '%s\n' "$admin_password" > data/initial-admin-password
    chown "$uid:$gid" data/initial-admin-password
    chmod 600 data/initial-admin-password
  else
    admin_password=$(cat data/initial-admin-password)
  fi
fi

docker compose up -d --build
attempt=0
while :; do
  health=$(docker inspect --format '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' wiregate-stage 2>/dev/null || true)
  if [ "$health" = healthy ]; then
    break
  fi
  if [ "$attempt" -ge 60 ]; then
    echo "WireGate staging did not become healthy. Recent logs:" >&2
    docker compose logs --tail=50 >&2 || true
    exit 1
  fi
  sleep 1
  attempt=$((attempt + 1))
done

echo
panel_port=${PANEL_PORT:-18080}
echo "WireGate staging is running. Open http://127.0.0.1:$panel_port on this Linux host."
echo "The SOCKS5 listener defaults to 127.0.0.1:1080 and is configurable in the panel."
if [ -n "$admin_password" ]; then
  echo "Administrator username: admin"
  echo "Initial administrator password: $admin_password"
  echo "Save this password now; it is not stored as plain text by the app."
  unset admin_password
else
  echo "Administrator account already initialized; its password was not changed."
fi
