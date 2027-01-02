#!/usr/bin/env bash
# Linux packet test. Enter an empty network namespace before creating any
# links, changing sysctls or touching nftables. No named network namespaces.
set -euo pipefail
if [[ ${1:-} != isolated ]]; then
    exec unshare --net -- bash "$0" isolated "$(readlink /proc/self/ns/net)"
fi
[[ -n ${2:-} && $(readlink /proc/self/ns/net) != "$2" && $(readlink /proc/self/ns/net) != "$(readlink /proc/1/ns/net)" ]]
# shellcheck source-path=SCRIPTDIR
source "$(dirname "$0")/hardening-firewall.sh"
tmp=$(mktemp -d)
pids=()
cleanup() {
    for pid in "${pids[@]}"; do kill "$pid" 2>/dev/null || true; done
    rm -rf "$tmp"
}
trap cleanup EXIT
echo 1 > /proc/sys/net/ipv4/ip_forward
echo 1 > /proc/sys/net/ipv6/conf/all/forwarding
ip link set lo up

# Simulate one Internet client and one Docker container on separate links.
setup_peer() {
    local dev=$1 v4=$2 v6=$3
    unshare --net sleep 120 &
    peer=$!
    pids+=("$peer")
    for _ in {1..100}; do
        [[ $(readlink /proc/$peer/ns/net) != "$(readlink /proc/self/ns/net)" ]] && break
        sleep 0.02
    done
    local -a ns=(nsenter -t "$peer" -n)
    ip link add "$dev" type veth peer name eth0 netns "$peer"
    ip link set "$dev" up
    ip addr add "$v4.1/24" dev "$dev"
    ip -6 addr add "$v6::1/64" dev "$dev" nodad
    "${ns[@]}" ip link set eth0 up
    "${ns[@]}" ip addr add "$v4.2/24" dev eth0
    "${ns[@]}" ip -6 addr add "$v6::2/64" dev eth0 nodad
    "${ns[@]}" ip route add default via "$v4.1"
    "${ns[@]}" ip -6 route add default via "$v6::1"
}
setup_peer wan 192.0.2 2001:db8:1
client=$peer
setup_peer br-test 198.51.100 2001:db8:2
container=$peer

listen() {
    nsenter -t "$1" -n python3 - "$tmp/$1" "${@:2}" <<'PY' &
import select, socket, sys
sockets = []
for arg in sys.argv[2:]:
    kind = socket.SOCK_DGRAM if arg.startswith("u") else socket.SOCK_STREAM
    s = socket.socket(socket.AF_INET6, kind)
    s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
    s.bind(("::", int(arg[1:])))
    if kind == socket.SOCK_STREAM:
        s.listen()
    sockets.append(s)
open(sys.argv[1], "w").close()
while True:
    for s in select.select(sockets, [], [])[0]:
        if s.type == socket.SOCK_STREAM:
            conn, _ = s.accept()
            with conn:
                conn.sendall(b"ok")
        else:
            _, peer = s.recvfrom(4)
            s.sendto(b"ok", peer)
PY
    pids+=("$!")
    for _ in {1..100}; do [[ -f $tmp/$1 ]] && return; sleep 0.02; done
    return 1
}
listen $$ t22 t8000 t443 u32100
listen "$container" t8443 u51820
listen "$client" t8080

probe() {
    nsenter -t "$1" -n python3 - "${@:2}" <<'PY'
import socket, sys
host, service, want = sys.argv[1:]
kind = socket.SOCK_DGRAM if service.startswith("u") else socket.SOCK_STREAM
s = socket.socket(socket.AF_INET6 if ":" in host else socket.AF_INET, kind)
s.settimeout(0.5)
try:
    s.connect((host, int(service[1:])))
    if kind == socket.SOCK_DGRAM:
        s.send(b"?")
    outcome = "allow" if s.recv(4) == b"ok" else "unexpected reply"
except socket.timeout:
    outcome = "drop"
if outcome != want:
    sys.exit(f"{host} {service}: expected {want}, got {outcome}")
PY
}
apply() {
    render_firewall "$@" > "$tmp/policy"
    nft -c -f "$tmp/policy"
    nft -f "$tmp/policy"
}

reject() {
    if render_firewall "$@" > "$tmp/policy" || [[ -s $tmp/policy ]]; then
        echo "Rendered invalid firewall input" >&2
        exit 1
    fi
}
reject 65536 any 0 0 22
reject 0 any 0 0 22
reject 443 any 443 0 22
reject 2222 "192.0.2.2 accept" 0 0 22
reject 2222 any 0 0 22 22 "2001:db8::1 accept"

# Native host INPUT and userland proxy, including a same-port IP restriction.
apply 22 192.0.2.2 443 32100 22
probe "$client" 192.0.2.1 t22 allow
probe "$client" 2001:db8:1::1 t22 drop
probe "$client" 2001:db8:1::1 t443 allow
probe "$client" 192.0.2.1 u32100 allow
probe "$client" 192.0.2.1 t8000 drop
probe $$ 127.0.0.1 t8000 allow

# Simulate Docker's DNAT on both families, including an alternate published port.
for family in ip ip6; do
    dest=198.51.100.2
    if [[ $family == ip6 ]]; then dest='[2001:db8:2::2]'; fi
    nft -f - <<NFT
table $family docker_test {
    chain nat_pre {
        type nat hook prerouting priority dstnat; policy accept;
        fib daddr type local tcp dport { 443, 9443 } dnat to $dest:8443
        fib daddr type local udp dport { 32100, 51820 } dnat to $dest:51820
    }
}
NFT
done
apply 32022 2001:db8:1::2 443 32100 22 22 192.0.2.2
probe "$client" 192.0.2.1 t22 allow
probe "$client" 192.0.2.1 t32022 drop
probe "$client" 2001:db8:1::1 t22 drop
probe "$client" 2001:db8:1::1 t32022 allow
apply 32022 192.0.2.2 443 32100 22 32022 2001:db8:1::2
for addr in 192.0.2.1 2001:db8:1::1; do
    probe "$client" "$addr" t32022 allow
    probe "$client" "$addr" t22 drop
    probe "$client" "$addr" t443 allow
    probe "$client" "$addr" u32100 allow
    probe "$client" "$addr" t9443 drop
done
probe "$client" 198.51.100.2 t8443 drop
probe "$client" 2001:db8:2::2 u51820 drop
probe "$container" 192.0.2.2 t8080 allow
probe "$container" 2001:db8:1::2 t8080 allow
apply 32023 any 0 0 22 32022 192.0.2.2
probe "$client" 192.0.2.1 t32022 allow
probe "$client" 2001:db8:1::1 t32022 drop
probe "$client" 2001:db8:1::1 t32023 allow
apply 32023 any 0 0 22
probe "$client" 192.0.2.1 t32022 drop
probe "$client" 192.0.2.1 t32023 allow
probe "$client" 192.0.2.1 t443 drop
probe "$client" 2001:db8:1::1 u32100 drop
# Dedicated exit with restricted SSH. Permit the exact WG mapping, deny
# unrelated HTTPS and a second DNAT mapping to the very same listener.
apply 32024 192.0.2.2 0 51820 22
probe "$client" 192.0.2.1 t32024 allow
probe "$client" 2001:db8:1::1 t32024 drop
probe "$client" 192.0.2.1 t22 drop
probe "$client" 192.0.2.1 t443 drop
probe "$client" 192.0.2.1 u51820 allow
probe "$client" 192.0.2.1 u32100 drop
probe "$client" 198.51.100.2 u51820 drop
probe "$container" 192.0.2.2 t8080 allow
nft delete table inet cuchi_guard
probe "$client" 192.0.2.1 t22 allow
probe "$client" 192.0.2.1 t9443 allow
echo "VPS firewall IPv4/IPv6 packet checks passed"
