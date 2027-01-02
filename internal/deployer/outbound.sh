#!/bin/bash
# Dedicated IPv4 WireGuard exit. Only the container's network namespace routes
# traffic. The portal sends the full validated configuration on stdin.
set -euo pipefail
umask 077
exec 8<&0 </dev/null
id=$1 image=$2 public_ip=$3 generation=$4 size=$5
base="/opt/cu-chi/$id/outbound"
name=cuchi-outbound
previous="$name-previous"
fail() { echo "CUCHI_ERROR_$1"; exit 1; }
exec 9>/run/lock/cuchi-outbound.lock
flock -w 120 9
if ! command -v docker >/dev/null || ! command -v modprobe >/dev/null; then
    export DEBIAN_FRONTEND=noninteractive
    packages=(kmod ca-certificates)
    if ! command -v docker >/dev/null; then packages+=(docker.io); fi
    apt-get -o DPkg::Lock::Timeout=120 update >/dev/null
    apt-get -o DPkg::Lock::Timeout=120 install -y "${packages[@]}" >/dev/null
fi
modprobe wireguard || fail wireguard_module_missing
systemctl enable --now docker >/dev/null
docker info >/dev/null || fail docker_unavailable
exists() { docker container inspect "$1" >/dev/null 2>&1; }
for c in cuchi-awg cuchi-xray cuchi-xray-previous cuchi-site cuchi-site-previous cuchi-gateway; do
    if exists "$c"; then fail foreign_container; fi
done
for c in "$name" "$previous"; do
    if exists "$c"; then
        [[ $(docker inspect -f '{{index .Config.Labels "io.cuchi.outbound"}}' "$c") == "$id" ]] || fail foreign_container
    fi
done
install -m 700 -d "$base"
if ! docker network inspect "$name" >/dev/null 2>&1; then
    docker network create --label "io.cuchi.outbound=$id" --subnet=172.29.111.0/24 "$name" >/dev/null
fi
[[ $(docker network inspect -f '{{index .Labels "io.cuchi.outbound"}}' "$name") == "$id" ]] || fail foreign_network

ready() {
    for _ in {1..20}; do
        if docker exec "$name" test -e /run/cuchi-ready >/dev/null 2>&1; then return 0; fi
        sleep 1
    done
    return 1
}
# The symlink is the commit point. A crash before it changes leaves the
# previous peer set authoritative, including on an automatic Docker restart.
settle() {
    local current pending
    current=$(readlink "$base/current" || true)
    if [[ -s $base/pending ]]; then
        read -r pending < "$base/pending" || return 1
        if [[ $pending != "$current" ]]; then
            if exists "$name" && [[ $(docker inspect -f '{{index .Config.Labels "io.cuchi.release"}}' "$name") == "$pending" ]]; then
                docker rm -f "$name" >/dev/null || return 1
            fi
            if exists "$previous"; then docker rename "$previous" "$name" || return 1; fi
            if exists "$name"; then
                docker start "$name" >/dev/null || return 1
                ready || return 1
                docker exec "$name" wg syncconf wg0 /config/current/wg0.conf || return 1
            fi
        fi
        rm -f "$base/pending" || return 1
    fi
    if exists "$previous"; then docker rm -f "$previous" >/dev/null || return 1; fi
}
settle || fail egress_rollback_failed
# A hard power loss can leave the uncommitted symlink on disk.
rm -f "$base/current.new"
stage=$(mktemp -d "$base/release.XXXXXXXX")
release=${stage##*/}
cleanup() {
    set +e
    settle || fail egress_rollback_failed
    local dir current
    current=$(readlink "$base/current")
    for dir in "$base"/release.*; do
        if [[ ${dir##*/} != "$current" ]]; then rm -rf "$dir"; fi
    done
    rm -f "$base/current.new" "$base/pending.new"
}
trap cleanup EXIT
trap 'exit 1' HUP TERM INT
cat <&8 > "$stage/wg0.conf"
exec 8<&-
# A disconnected SSH channel must not look like a shortened peer list.
[[ $(wc -c < "$stage/wg0.conf") -eq $size ]] || fail outbound_configuration_invalid
printf '%s\n' "$generation" > "$stage/generation"
# The fence survives failed jobs and lost SSH acknowledgements. A retry may
# present the same immutable snapshot, never a different set at that revision.
digest=$(sha256sum "$stage/wg0.conf" | cut -d' ' -f1)
if [[ -f $base/fence ]]; then
    read -r last hash < "$base/fence"
    if (( generation < last )) || { (( generation == last )) && [[ $hash != "$digest" ]]; }; then fail stale_generation; fi
fi
printf '%s %s\n' "$generation" "$digest" > "$base/fence.new"
mv "$base/fence.new" "$base/fence"
docker image inspect "$image" >/dev/null 2>&1 || docker pull "$image" >/dev/null
# Include every local IPv4 alias to prevent access to host services over
# public addresses. Private, metadata and peer destinations are also blocked.
locals=$( { echo "$public_ip"; ip -o -4 addr show | awk '{print $4}' | cut -d/ -f1; } | LC_ALL=C sort -u | xargs)
cat > "$stage/start.sh" <<'RUNTIME'
#!/bin/sh
set -efu
iptables -P FORWARD DROP
iptables -P INPUT DROP
iptables -A INPUT -i lo -j ACCEPT
iptables -A INPUT -i eth0 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
iptables -A INPUT -i eth0 -p udp --dport 51820 -j ACCEPT
for dst in $LOCAL_IPS 0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 168.63.129.16 169.254.0.0/16 172.16.0.0/12 192.0.0.0/24 192.168.0.0/16 198.18.0.0/15 224.0.0.0/4 240.0.0.0/4; do
    iptables -A FORWARD -i wg0 -d "$dst" -j DROP
done
iptables -A FORWARD -i wg0 -o eth0 -s 172.30.0.0/16 -m conntrack --ctstate NEW,ESTABLISHED,RELATED -j ACCEPT
iptables -A FORWARD -i eth0 -o wg0 -d 172.30.0.0/16 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
iptables -t nat -A POSTROUTING -s 172.30.0.0/16 -o eth0 -j MASQUERADE
iptables -t mangle -A FORWARD -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu
ip link add wg0 type wireguard
ip address add 172.30.0.1/16 dev wg0
if [ -s /config/current/wg0.conf ]; then wg setconf wg0 /config/current/wg0.conf; fi
ip link set wg0 mtu 1280 up
touch /run/cuchi-ready
exec tail -f /dev/null
RUNTIME
runtime=$( { cat "$stage/start.sh"; printf '%s\n' "$image" "$locals"; } | sha256sum | cut -d' ' -f1)
# The immutable startup path stays valid after a peers-only release is removed.
if [[ ! -s $base/start.$runtime ]]; then mv "$stage/start.sh" "$base/start.$runtime"; fi
printf '%s\n' "$release" > "$base/pending.new"
mv "$base/pending.new" "$base/pending"
if exists "$name" && [[ $(docker inspect -f '{{index .Config.Labels "io.cuchi.runtime"}}' "$name") != "$runtime" ]]; then
    docker stop -t 3 "$name" >/dev/null
    docker rename "$name" "$previous"
fi
if ! exists "$name"; then
    docker run -d --name "$name" --network "$name" --restart unless-stopped \
        --label "io.cuchi.outbound=$id" --label "io.cuchi.release=$release" --label "io.cuchi.runtime=$runtime" \
        --cap-drop ALL --cap-add NET_ADMIN --security-opt no-new-privileges \
        --read-only --tmpfs /run --tmpfs /tmp --sysctl net.ipv4.ip_forward=1 \
        --sysctl net.ipv6.conf.default.disable_ipv6=1 --sysctl net.ipv6.conf.all.disable_ipv6=1 \
        --log-driver json-file --log-opt max-size=5m --log-opt max-file=2 \
        --env "LOCAL_IPS=$locals" -p 0.0.0.0:51820:51820/udp -v "$base:/config:ro" \
        --entrypoint /bin/sh "$image" "/config/start.$runtime" >/dev/null || fail runtime_start_failed
else
    docker start "$name" >/dev/null
fi
ready || fail runtime_start_failed

peer_list() { awk '/^PublicKey = /{k=$3} /^AllowedIPs = /{print k, $3}' "$1" | LC_ALL=C sort; }
peer_list "$stage/wg0.conf" > "$stage/peers"
# Never block a pure peer revocation on an external IP-check service.
old=/dev/null
if [[ -f $base/current/peers ]]; then old=$base/current/peers; fi
LC_ALL=C comm -23 "$old" "$stage/peers" > "$stage/removed"
LC_ALL=C comm -13 "$old" "$stage/peers" > "$stage/added"
if [[ -s $stage/removed && ! -s $stage/added ]] ||
   [[ -s $base/current/revocation && $(cat "$base/current/generation") == "$generation" ]]; then
    printf '1\n' > "$stage/revocation"
else
    docker exec "$name" sh -ec '
        get() { curl -q --noproxy "*" -4fsS --proto "=https" --connect-timeout 4 --max-time 7 --max-filesize 4096 "$1"; }
        for ip in 1.1.1.1 1.0.0.1; do
            trace=$(get "https://$ip/cdn-cgi/trace") || continue
            actual=$(echo "$trace" | sed -n "s/^ip=//p")
            [ -n "$actual" ] || continue
            [ "$actual" = "$1" ] || exit 1
            exit 0
        done
        actual=$(get https://checkip.amazonaws.com/)
        [ "$actual" = "$1" ]
    ' -- "$public_ip" || fail outbound_ip_mismatch
fi
# A slot can be reused by an unrelated entry. Drop the old authorization
# first, then discard residual NAT sessions before installing the new key.
if [[ -s $stage/removed || -s $stage/added ]]; then
    docker exec "$name" sh -ec '
        while read -r key addr; do
            wg set wg0 peer "$key" remove
        done < "$1/removed"
        cat "$1/removed" "$1/added" | while read -r key addr; do
            conntrack -D -f ipv4 -s "${addr%/*}" >/dev/null 2>&1 ||
                { flows=$(conntrack -L -f ipv4 -s "${addr%/*}" 2>/dev/null) && [ -z "$flows" ]; } || exit 1
        done
    ' -- "/config/$release"
fi
# syncconf retains sessions for all unchanged public keys.
docker exec "$name" wg syncconf wg0 "/config/$release/wg0.conf"
docker exec "$name" sh -ec '
    [ "$(wg show wg0 listen-port)" = 51820 ]
    [ "$(wg show wg0 public-key)" = "$(sed -n "s/^PrivateKey = //p" "$1" | wg pubkey)" ]
' -- "/config/$release/wg0.conf"
docker exec "$name" wg show wg0 allowed-ips | awk '{print $1, $2}' | LC_ALL=C sort > "$stage/actual"
cmp -s "$stage/peers" "$stage/actual" || fail runtime_start_failed
ln -s "$release" "$base/current.new"
mv -Tf "$base/current.new" "$base/current"
printf 'CUCHI_OUTBOUND_OK\n'
