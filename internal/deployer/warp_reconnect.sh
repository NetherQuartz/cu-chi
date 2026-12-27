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
    # The standard installer guards AWG forwarding, reinstalls the WG peer
    # and restores the deny route even if warp0 disappeared. Rebind the WG
    # socket to a fresh kernel-selected port without touching awg0.
    (( SECONDS < 15 )) || exit 1
    # Evaluate these paths in the container. Bound the installer there too,
    # since a disconnected Docker client does not cancel its exec process.
    # shellcheck disable=SC2016
    timeout -k 1 14 docker exec "$cid" sh -ec '
        [ "$(cat /config/egress-mode)" = warp ] &&
        [ "$(cat /run/cuchi-egress-mode)" = warp ] &&
        test -f /run/cuchi-ready && test -s /config/warp.conf && test -s /config/warp-address || exit 78
        timeout -k 1 10 /usr/local/bin/cuchi-egress warp
        wg set warp0 listen-port 0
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
if (inbound["protocol"] != "vless" or inbound["streamSettings"]["network"] != "xhttp" or
    deny != {"protocol": "blackhole", "tag": "deny"} or
    warp["protocol"] != "wireguard" or warp["tag"] != "warp" or
    settings["noKernelTun"] is not True or peer["allowedIPs"] != ["0.0.0.0/0"] or
    settings["remoteDNS"] != ["1.1.1.1"] or config["dns"]["tag"] != "warp-dns" or
    config["dns"]["servers"] != settings["remoteDNS"] or
    [r["outboundTag"] for r in config["routing"]["rules"]] != ["warp", "deny", "warp"]):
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
