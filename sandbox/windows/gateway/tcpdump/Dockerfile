# tcpdump for the Windows sandbox's compose gateway (docker-compose.sandbox.yml,
# service `tcpdump`, container sbx-tcpdump): writes the raw bridge pcap.
#
# #3923: replaces nicolaka/netshoot:v0.17, a whole network toolbox (246 fixable
# CRITICAL/HIGH findings in its bundled Go tools) used here for one binary.
# Built on the derived Alpine base, which the base-image loop keeps clean and
# re-pins. The compose command runs `tcpdump ...` directly, as it did on
# netshoot (no entrypoint there either).
#
# Build on a host WITH internet. The container runs on the host network with
# NET_ADMIN/NET_RAW only, writing into the run's result directory.
FROM ghcr.io/xore-inc/base-alpine:3.25@sha256:1516bc1944a50c0ab95539e1dfdaef48174a90f905c3e0064b51f64d19787d78

RUN apk upgrade --no-cache \
    && apk add --no-cache tcpdump
