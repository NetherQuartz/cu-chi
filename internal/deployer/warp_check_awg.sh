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
warp_lookup() {
    answers=$(dig -4 -b 10.66.255.254 "@$1" "$2." A +short +time=2 +tries=1 +notcp +ignore) || {
        [ "$?" = 9 ] && return 28
        return 2
    }
    addr=$(printf '%s\n' "$answers" | awk '/^[0-9.]+$/ {print; exit}') || return 2
    warp_ipv4 "$addr" || return 6
    printf '%s' "$addr"
}
warp_resolver() {
    rc=0
    warp_lookup "$1" example.com >/dev/null || rc=$?
    case "$rc" in
        0) answer=ok ;;
        28) answer=timeout ;;
        6) answer=dns ;;
        *) return 1 ;;
    esac
    printf '%s=%s\n' "$1" "$answer"
}
warp_dns() {
    warp_resolver 1.1.1.1 & p1=$!
    warp_resolver 1.0.0.1 & p2=$!
    warp_resolver 8.8.8.8 & p3=$!
    failed=0
    for job in "$p1" "$p2" "$p3"; do wait "$job" || failed=1; done
    return "$failed"
}
warp_fetch() {
    url=$1
    host=${url#https://}
    host=${host%%/*}
    case "$host" in
        1.1.1.1|1.0.0.1|8.8.8.8) addr=$host ;;
        *)
            addr=
            for resolver in 1.1.1.1 8.8.8.8 1.0.0.1; do
                if addr=$(warp_lookup "$resolver" "$host"); then break; else
                    case "$?" in 6|28) ;; *) return 2 ;; esac
                fi
            done
            [ -n "$addr" ] || return 6 ;;
    esac
    curl -q --noproxy '*' -4 --interface probe0 --resolve "$host:443:$addr" \
        --proto '=https' --silent --max-filesize 4096 --max-time 8 \
        --connect-timeout 5 --write-out '\n%{http_code}' "$url"
}
