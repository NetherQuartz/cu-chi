#!/bin/sh
# Sent in the temporary peer archive. Works with already-installed AWG
# runtimes that only ship the original single-address probe.
set -eu
umask 077
amneziawg-go -f probe0 >/tmp/probe.log 2>&1 &
pid=$!
# Discard the batch if the local AWG client died during the probe.
trap 'kill "$pid" 2>/dev/null || exit 1' EXIT
trap 'exit 1' INT TERM
for _ in $(seq 1 50); do
    [ -S /run/amneziawg/probe0.sock ] && break
    sleep 0.1
done
# Only the Docker-local AWG transport endpoint is resolved before lockdown.
awg setconf probe0 /config/probe.conf
ip address add 10.66.255.254/32 dev probe0
ip link set dev probe0 mtu 1280 up
# The AWG server remains on a directly connected Docker subnet. Retain
# only its outer UDP transport outside the tunnel, including on route loss.
iptables -P OUTPUT DROP
iptables -A OUTPUT -o eth0 -p udp --dport 51820 -j ACCEPT
iptables -A OUTPUT -o probe0 -j ACCEPT
ip route replace default dev probe0
kill -0 "$pid"
warp_fetch() {
    url=$1
    host=${url#https://}
    host=${host%%/*}
    if [ "$host" = 1.1.1.1 ]; then
        addr=1.1.1.1
    else
        answers=$(dig -4 -b 10.66.255.254 @1.1.1.1 "$host." A +short +time=3 +tries=2) || {
            # dig returns 9 if the resolver didn't answer.
            [ "$?" = 9 ] && return 6
            return 2
        }
        addr=$(printf '%s\n' "$answers" | awk '/^[0-9.]+$/ {print; exit}') || return 2
        warp_ipv4 "$addr" || return 6
    fi
    curl -q --noproxy '*' -4 --interface probe0 --resolve "$host:443:$addr" \
        --proto '=https' --silent --fail --max-filesize 4096 --max-time 8 \
        --connect-timeout 5 --write-out '\n%{http_code}' "$url"
}
