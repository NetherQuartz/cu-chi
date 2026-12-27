#!/bin/sh
set -eu
amneziawg-go -f probe0 >/tmp/probe.log 2>&1 &
pid=$!
trap 'kill "$pid" 2>/dev/null || true' EXIT INT TERM
for _ in $(seq 1 50); do [ -S /run/amneziawg/probe0.sock ] && break; sleep 0.1; done
awg setconf probe0 /config/probe.conf
ip address add 10.66.255.254/32 dev probe0
ip link set dev probe0 mtu 1280 up
# The peer is on the Docker network. No fallback for the actual test
# traffic if the probe interface disappears.
iptables -P OUTPUT DROP
iptables -A OUTPUT -o eth0 -p udp --dport 51820 -j ACCEPT
iptables -A OUTPUT -o probe0 -j ACCEPT
ip route replace default dev probe0
. /usr/local/lib/cuchi-uplink-check.sh
for _ in 1 2 3; do
 if uplink_dns 10.66.255.254; then
  if uplink_https 10.66.255.254 "${CUCHI_EXPECT_WARP:-direct}"; then exit 0
  elif [ "$?" = 2 ]; then exit 1
  fi
 fi
 sleep 1
done
exit 1
