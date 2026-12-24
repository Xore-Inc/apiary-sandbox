#!/usr/bin/env bash
# Smoke test of the tcpdump image: it captures on the loopback interface into a pcap,
# with the two capabilities the gateway gives it.
set -euo pipefail
image=${IMAGE:?set IMAGE to the image to test}
docker run --rm --network none --cap-drop ALL --cap-add NET_ADMIN --cap-add NET_RAW \
  --cap-add SETUID --cap-add SETGID "$image" sh -ec '
  tcpdump -i lo -w /tmp/c.pcap >/tmp/c.log 2>&1 &
  sleep 2
  ping -c 3 127.0.0.1 >/dev/null
  sleep 2
  kill -INT $!
  wait $! || true
  n=$(tcpdump -r /tmp/c.pcap 2>/dev/null | wc -l)
  echo "tcpdump smoke: $n packets"
  [ "$n" -ge 6 ] || { cat /tmp/c.log; exit 1; }'
