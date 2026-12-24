#!/usr/bin/env bash
# Smoke test of the two GHOSTS images together, on a network with no route out: the API
# starts against a fresh PostgreSQL and serves /api/machines, and the client enrols.
# Usage: ghosts.sh API_IMAGE CLIENT_IMAGE
set -euo pipefail
api=${1:?API image}
client=${2:?client image}
here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
db=$(awk '$1 == "image:" && $2 ~ /postgres/ { print $2; exit }' "$here/../ghosts/compose.yml")
net=smoke-ghosts-$$
cleanup() {
  docker rm -f "$net-db" "$net-api" "$net-client" >/dev/null 2>&1 || true
  docker network rm "$net" >/dev/null 2>&1 || true
}
trap cleanup EXIT
pw=$(head -c 18 /dev/urandom | base64 | tr -dc A-Za-z0-9)
docker network create --internal "$net" >/dev/null
POSTGRES_PASSWORD=$pw docker run -d --name "$net-db" --network "$net" --network-alias ghosts-postgres \
  -e POSTGRES_DB=ghosts -e POSTGRES_USER=ghosts -e POSTGRES_PASSWORD "$db" >/dev/null
for _ in $(seq 1 60); do
  docker exec "$net-db" pg_isready -q -h 127.0.0.1 -U ghosts && break
  sleep 1
done
ConnectionStrings__DefaultConnection="Host=ghosts-postgres;Port=5432;Database=ghosts;User Id=ghosts;Password=$pw;" \
  docker run -d --name "$net-api" --network "$net" --network-alias ghosts-api \
  -e ConnectionStrings__DefaultConnection "$api" >/dev/null
machines() {
  docker exec "$net-api" curl -fsS http://127.0.0.1:5000/api/machines
}
up=0
for _ in $(seq 1 90); do
  if machines >/dev/null 2>&1; then
    up=1
    break
  fi
  sleep 1
done
[ "$up" = 1 ] || {
  docker logs "$net-api" 2>&1 | tail -30
  echo "ghosts smoke: the API never answered" >&2; exit 1
}
echo "ghosts smoke: API serves /api/machines"
docker run -d --name "$net-client" --network "$net" "$client" >/dev/null
for _ in $(seq 1 120); do
  if machines | grep -q '"id"'; then
    echo "ghosts smoke: client enrolled"
    exit 0
  fi
  sleep 1
done
docker logs "$net-client" 2>&1 | tail -30
echo "ghosts smoke: the client never enrolled" >&2
exit 1
