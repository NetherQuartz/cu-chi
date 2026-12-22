#!/bin/sh
set -eu
umask 077
if [ "${1:-}" = init ]; then exec /usr/local/bin/cuchi-gateway-config init; fi
[ "$#" -eq 0 ] || [ "$1" = probe ] || exit 2
# Dedicated container namespace only. Fail closed before any interface is up.
iptables -P FORWARD DROP
ip6tables -P FORWARD DROP
iptables -P INPUT DROP
iptables -A INPUT -i lo -j ACCEPT
iptables -A INPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
router=$(cat /config/lan/router-ip)
# Validate before passing a stored value to an option-taking CLI.
case "$router" in ''|*[!0-9.]*) echo 'Invalid router address' >&2; exit 1;; esac
iptables -A INPUT -i eth0 -s "$router/32" -p udp --dport 51820 -j ACCEPT
/usr/local/bin/cuchi-gateway-config prepare
address=$(cat /run/uplink-address)
uplink=awg0
if [ -f /run/xray.json ]; then uplink=xray0; fi
ip route add unreachable default metric 32760 table 200
ip route add unreachable default metric 32760 table 201
ip rule add priority 100 iif wg0 lookup 200
ip rule add priority 101 iif "$uplink" lookup 201
ip rule add priority 102 from "$address" lookup 200
# Host WAN/default routes stay untouched: tunnel transport uses eth0/main.
ip link add wg0 type wireguard
wg setconf wg0 /config/lan/wg0.conf
ip address add 10.77.0.1/24 dev wg0
ip link set wg0 mtu 1280 up
ip route add default dev wg0 metric 10 table 201
if [ "$uplink" = xray0 ]; then
 xray run -c /run/xray.json &
else
 mkdir -p /run/amneziawg
 amneziawg-go -f awg0 &
fi
pid=$!
cleanup() {
 trap - EXIT INT TERM
 iptables -P FORWARD DROP
 iptables -F FORWARD
 kill "$pid" 2>/dev/null || true
 ip link del wg0 2>/dev/null || true
 ip link del "$uplink" 2>/dev/null || true
 rm -f /run/cuchi-gateway-ready
}
trap cleanup EXIT
trap 'exit 0' INT TERM
if [ "$uplink" = xray0 ]; then
 for i in $(seq 1 50); do ip link show xray0 >/dev/null 2>&1 && break; sleep 0.1; done
else
 for i in $(seq 1 50); do [ -S /run/amneziawg/awg0.sock ] && break; sleep 0.1; done
 awg setconf awg0 /run/uplink.conf
fi
ip address add "$address" dev "$uplink"
ip link set "$uplink" mtu 1280 up
ip route add default dev "$uplink" metric 10 table 200
# Only decrypted LAN -> selected uplink, and the established reverse path. No eth0 fallback.
iptables -A FORWARD -i wg0 -o "$uplink" -j ACCEPT
iptables -A FORWARD -i "$uplink" -o wg0 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
iptables -t nat -A POSTROUTING -o "$uplink" -j MASQUERADE
iptables -t mangle -A FORWARD -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu
touch /run/cuchi-gateway-ready
if [ "${1:-}" = probe ]; then
 . /usr/local/lib/cuchi-gateway-health.sh
 wait_for_gateway_egress /usr/local/bin/cuchi-gateway-healthcheck
 exit 0
fi
printf 'Cuchi gateway started; forwarding is restricted to WireGuard -> %s\n' "$uplink"
wait "$pid"
