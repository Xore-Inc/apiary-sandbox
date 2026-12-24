#!/usr/bin/env bash
# Smoke test of the inetsim image: INetSim starts and its DNS service answers.
# The load behaviour is checked with the netgw image by sandbox/netgw/image-smoke.sh.
set -euo pipefail
image=${IMAGE:?set IMAGE to the image to test}
here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
work=$(mktemp -d)
name=smoke-inetsim-$$
trap 'docker rm -f "$name" >/dev/null 2>&1 || true; rm -rf -- "$work"' EXIT
printf '%s\n' 'service_bind_address 0.0.0.0' 'service_run_as_user root' 'start_service dns' \
  'dns_default_ip 10.10.10.1' 'dns_bind_port 53' >"$work/inetsim.conf"
chmod 0755 "$work"
chmod 0644 "$work/inetsim.conf"
docker run -d --name "$name" --init --network none \
  -v "$work/inetsim.conf:/etc/inetsim/inetsim.conf:ro,z" \
  -v "$here/../netgw/dns-burst.pl:/dns-burst.pl:ro,z" "$image" >/dev/null
for _ in $(seq 1 30); do
  if docker exec "$name" perl /dns-burst.pl 1 1 udp 2>/dev/null | grep -q '^1 1$'; then
    echo "inetsim smoke: ok"
    exit 0
  fi
  sleep 1
done
docker logs "$name" 2>&1 | tail -20
echo "inetsim smoke: DNS never answered" >&2
exit 1
