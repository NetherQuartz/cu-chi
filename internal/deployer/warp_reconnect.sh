# Reuse the installed registration and the protocol's deployment lock.
set -euo pipefail
umask 077
exec 2>/dev/null
id=$1 protocol=$2 revision=$3 image=$4 web_image=$5
base="/opt/cu-chi/$id"
invalid() { echo WARP_RECONNECT_INVALID; exit 0; }
busy() { echo WARP_RECONNECT_BUSY; exit 0; }
inspect() { timeout -k 1 4 docker "$@"; }
lock() {
    exec 9>"$1"
    flock -n -E 75 9 || { [[ $? == 75 ]] && busy; exit 1; }
}
container_id() {
    local cid
    cid=$(inspect container inspect -f '{{.Id}}' "$1") || return 1
    [[ $cid =~ ^[0-9a-f]{64}$ ]] || return 1
    printf '%s' "$cid"
}

case "$protocol" in
awg)
    lock /run/lock/cuchi-awg.lock
    [[ -f $base/generation && ! -L $base/generation ]] || invalid
    [[ $(<"$base/generation") == "$revision" ]] || busy
    [[ ! -L $base/config && -f $base/config/egress-mode && ! -L $base/config/egress-mode &&
       $(<"$base/config/egress-mode") == warp ]] || invalid
    cid=$(container_id cuchi-awg)
    owner=$(inspect network inspect -f '{{index .Labels "io.cuchi.server"}}' cuchi-awg)
    [[ $owner == "$id" ]] || invalid
    ref=$(inspect container inspect -f '{{.Config.Image}}' "$cid")
    [[ $ref =~ ^ghcr\.io/netherquartz/cu-chi-awg@sha256:[a-f0-9]{64}$ ]] || invalid
    digest=$(inspect image inspect -f '{{.Id}}' "$ref")
    meta=$(inspect container inspect -f '{{index .Config.Labels "io.cuchi.server"}} {{.Image}} {{.HostConfig.NetworkMode}} {{.State.Running}} {{range .Mounts}}{{if eq .Destination "/config"}}{{.Type}} {{.RW}} {{.Source}}{{end}}{{end}}' "$cid")
    [[ $meta == "$id $digest cuchi-awg true bind false $base/config" ]] || invalid
    (( SECONDS < 15 )) || exit 1
    # Evaluate these paths in the container. Bound the installer there too,
    # since a disconnected Docker client does not cancel its exec process.
    # shellcheck disable=SC2016
    timeout -k 1 20 docker exec "$cid" sh -ec '
        [ "$(cat /config/egress-mode)" = warp ] &&
        [ "$(cat /run/cuchi-egress-mode)" = warp ] &&
        test -f /run/cuchi-ready && test -s /config/warp.conf && test -s /config/warp-address || exit 78
        peer=$(sed -n "s/^PublicKey = //p" /config/warp.conf)
        public=$(sed -n "s/^PrivateKey = //p" /config/warp.conf | wg pubkey) || exit 78
        address=$(cat /config/warp-address)
        [ -n "$peer" ] && [ -n "$address" ] || exit 78
        # A jump somewhere in FORWARD is insufficient: the legacy eth0
        # allow rule must be unreachable for traffic from awg0.
        guarded() {
            [ "$(iptables -S FORWARD | sed -n 2p)" = "-A FORWARD -i awg0 -j CUCHI-EGRESS" ] &&
            [ "$(iptables -S CUCHI-EGRESS)" = "-N CUCHI-EGRESS
-A CUCHI-EGRESS -s 10.66.0.0/16 -o warp0 -j ACCEPT
-A CUCHI-EGRESS -j DROP" ]
        }
        ready() {
            guarded &&
            iptables -C FORWARD -i warp0 -o awg0 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT &&
            iptables -t nat -C POSTROUTING -s 10.66.0.0/16 -o warp0 -j MASQUERADE &&
            ip -4 rule show | grep -Eq "^100:[[:space:]]+from all iif awg0 lookup 200$" &&
            ip -4 route show table 200 | grep -Eq "^unreachable default metric 32760([[:space:]]|$)" &&
            ip -4 route get 192.0.2.1 from 10.66.0.2 iif awg0 | grep -q " dev warp0 table 200" &&
            ip -o -4 addr show dev warp0 | grep -Fq " inet $address " &&
            ip -o link show dev warp0 | grep -Eq "[<,]UP[,>].* mtu 1280 " &&
            [ "$(wg show warp0 public-key)" = "$public" ] &&
            [ "$(wg show warp0 peers)" = "$peer" ] &&
            [ "$(wg show warp0 allowed-ips | cut -f2)" = "0.0.0.0/0" ] &&
            [ "$(wg show warp0 persistent-keepalive | cut -f2)" = 25 ] &&
            endpoint=$(wg show warp0 endpoints | cut -f2) &&
            [ -n "$endpoint" ] && [ "$endpoint" != "(none)" ]
        }
        reset=no
        if ready; then
            last=$(wg show warp0 latest-handshakes | cut -f2)
            if [ "$last" -eq 0 ] || [ "$(( $(date +%s) - last ))" -ge 180 ]; then
                reset=yes
            fi
        else
            # Only a broken stack needs the installer and its temporary
            # FORWARD guard. Never remove a guard on partial failure.
            if ! timeout -k 1 10 /usr/local/bin/cuchi-egress warp || ! ready; then
                guarded || [ "$(iptables -S FORWARD | sed -n 2p)" = "-A FORWARD -i awg0 -j DROP" ] ||
                    iptables -w 2 -I FORWARD 1 -i awg0 -j DROP
                exit 1
            fi
        fi
        old=$(wg show warp0 listen-port)
        if [ "$reset" = yes ]; then
            # An expired session may need a fresh handshake. Reuse its
            # resolved endpoint, avoiding DNS and preserving all AWG peers.
            wg set warp0 listen-port 0 peer "$peer" remove peer "$peer" \
                endpoint "$endpoint" allowed-ips 0.0.0.0/0 persistent-keepalive 25
        else
            wg set warp0 listen-port 0
        fi
        [ "$(wg show warp0 listen-port)" != "$old" ] && ready || exit 1
    ' >/dev/null || { [[ $? == 78 ]] && invalid; exit 1; }
    ;;
xhttp)
    lock /run/lock/cuchi-xray.lock
    base="$base/xhttp"
    [[ ! -e $base/pending ]] || busy
    [[ -f $base/current && ! -L $base/current && ! -L $base ]] || invalid
    read -r release deployed extra < "$base/current" || invalid
    [[ $release =~ ^release\.[a-zA-Z0-9]{8}$ && $deployed =~ ^[0-9]+$ && -z $extra ]] || invalid
    [[ $deployed == "$revision" ]] || busy
    file="$base/$release/server.json"
    [[ -f $file && ! -L $file && ! -L $base/$release ]] || invalid
    owner=$(inspect network inspect -f '{{index .Labels "io.cuchi.xhttp"}}' cuchi-xhttp)
    [[ $owner == "$id" ]] || invalid
    verify_runtime() {
        local digest meta
        digest=$(inspect image inspect -f '{{.Id}}' "$2")
        meta=$(inspect container inspect -f '{{index .Config.Labels "io.cuchi.xhttp"}} {{.Image}} {{.HostConfig.NetworkMode}} {{.State.Running}}' "$1")
        [[ $meta == "$id $digest cuchi-xhttp true" ]] || invalid
    }
    cid=$(container_id cuchi-xray)
    site=$(container_id cuchi-site)
    verify_runtime "$site" "$web_image"
    verify_runtime "$cid" "$image"
    mount=$(inspect container inspect -f '{{index .Config.Labels "io.cuchi.release"}} {{json .Args}} {{range .Mounts}}{{if eq .Destination "/config.json"}}{{.Type}} {{.RW}} {{.Source}}{{end}}{{end}}' "$cid")
    [[ $mount == "$release "'["run","-c","/config.json"]'" bind false $file" ]] || invalid
    # Check the committed file locally. Only the generated deny/WARP pair
    # and its tunnel DNS are eligible. No configuration is sent to the NAS.
    command -v python3 >/dev/null
    timeout 4 python3 -I -S - "$file" <<'PY' || invalid
import json, sys
with open(sys.argv[1], "rb") as f:
    config = json.load(f)
inbound, = config["inbounds"]
deny, warp = config["outbounds"]
settings = warp["settings"]
peer, = settings["peers"]
# A NAS upgrade does not rewrite installed backends. Recognize both
# generated forms, rejecting mixed policies and host DNS fallback.
dns = {"servers": ["1.1.1.1"], "queryStrategy": "UseIPv4", "tag": "warp-dns"}
if "targetStrategy" in warp:
    if warp["targetStrategy"] != "ForceIPv4" or config["dns"]["enableParallelQuery"] is not True:
        sys.exit(1)
    dns.update(servers=["1.1.1.1", "1.0.0.1", "8.8.8.8"], enableParallelQuery=True)
routing = {"domainStrategy": "IPOnDemand", "rules": [
    {"type": "field", "inboundTag": ["warp-dns"], "outboundTag": "warp"},
    {"type": "field", "ip": ["geoip:private", "::/0"], "outboundTag": "deny"},
    {"type": "field", "ip": ["0.0.0.0/0"], "outboundTag": "warp"},
]}
if (inbound["protocol"] != "vless" or inbound["streamSettings"]["network"] != "xhttp" or
    deny != {"protocol": "blackhole", "tag": "deny"} or
    warp["protocol"] != "wireguard" or warp["tag"] != "warp" or
    settings["noKernelTun"] is not True or peer["allowedIPs"] != ["0.0.0.0/0"] or
    settings["remoteDNS"] != dns["servers"] or config["dns"] != dns or config["routing"] != routing):
    sys.exit(1)
PY
    # Xray owns the userspace WireGuard session. Restart only its validated
    # container by immutable ID, leaving the website and its TLS state alone.
    (( SECONDS < 15 )) || exit 1
    timeout -k 1 10 docker restart -t 3 "$cid" >/dev/null
    [[ $(inspect container inspect -f '{{.State.Running}}' "$cid") == true ]] || exit 1
    ;;
*) invalid ;;
esac
echo WARP_RECONNECT_OK
