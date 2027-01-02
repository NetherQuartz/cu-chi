# Read the committed release on the VPS. No user credentials leave the host.
set -euo pipefail
umask 077
exec 2>/dev/null
id=$1 revision=$2 image=$3 web_image=$4 domain=$5 template=$6
egress=${7:-warp}
[[ $egress == warp || $egress =~ ^outbound:[0-9.]+$ ]] || exit 1
base="/opt/cu-chi/$id/xhttp"
backend=cuchi-xray
site=cuchi-site
network=cuchi-xhttp
result=management
cid=
docker_local() { timeout -k 1 4 docker "$@"; }
finish() { result=$1; exit 0; }
cleanup() {
    trap - EXIT INT TERM HUP
    set +e
    # Remove only the container ID created by this invocation. Never stop
    # another probe or a production container by a potentially reused name.
    if [[ -n $cid ]]; then
        if ! docker_local rm -f "$cid" >/dev/null; then
            remaining=$(docker_local ps -aq --no-trunc --filter "id=$cid") && [[ -z $remaining ]] || result=management
        fi
    fi
    if [[ $result == report ]]; then
        printf '%s\n' "$report"
    else
        printf 'XHTTP_HEALTH_%s\n' "$result"
    fi
}
trap cleanup EXIT
trap 'exit 1' INT TERM HUP
exec 9>/run/lock/cuchi-xray.lock
flock -n -E 75 9 || { [[ $? == 75 ]] && finish skipped; finish management; }
for cmd in python3 docker nsenter ss curl; do command -v "$cmd" >/dev/null || finish management; done
backend_id=$(docker_local container inspect -f '{{.Id}}' "$backend")
if [[ -z $domain && $egress == outbound:* ]]; then
    base="/opt/cu-chi/$id/xray"
    [[ -f $base/generation && ! -L $base/generation ]] || finish configuration
    [[ $(<"$base/generation") == "$revision" ]] || finish skipped
    # The REALITY control shares the Xray backend's loopback namespace.
    site_id=$backend_id
    release=$(docker_local container inspect -f '{{index .Config.Labels "io.cuchi.release"}}' "$backend_id")
    digest=$(docker_local image inspect -f '{{.Id}}' "$image")
    meta=$(docker_local container inspect -f '{{index .Config.Labels "io.cuchi.xray"}} {{.Image}} {{.State.Running}}' "$backend_id")
    [[ $meta == "$id $digest true" ]] || finish configuration
else
    [[ ! -e $base/pending ]] || finish skipped
    [[ -f $base/current && ! -L $base/current ]] || finish configuration
    read -r release deployed extra < "$base/current" || finish configuration
    [[ $deployed =~ ^[0-9]+$ && -z $extra ]] || finish configuration
    [[ $deployed == "$revision" ]] || finish skipped
    # Caddy can span multiple backend revisions.
    owner=$(docker_local network inspect -f '{{index .Labels "io.cuchi.xhttp"}}' "$network")
    [[ $owner == "$id" ]] || finish configuration
    verify_runtime() {
        local digest meta
        digest=$(docker_local image inspect -f '{{.Id}}' "$2")
        meta=$(docker_local container inspect -f '{{index .Config.Labels "io.cuchi.xhttp"}} {{.Image}} {{.HostConfig.NetworkMode}} {{.State.Running}}' "$1")
        [[ $meta == "$id $digest $network true" ]] || finish configuration
    }
    site_id=$(docker_local container inspect -f '{{.Id}}' "$site")
    verify_runtime "$site_id" "$web_image"
    verify_runtime "$backend_id" "$image"
fi
[[ $release =~ ^release\.[a-zA-Z0-9]{8}$ ]] || finish configuration
if [[ -z $domain ]]; then
    [[ -f $base/$release/public-key && ! -L $base/$release/public-key ]] || finish configuration
fi
file="$base/$release/server.json"
[[ -f $file && ! -L $file && ! -L $base/$release ]] || finish configuration
mount=$(docker_local container inspect -f '{{index .Config.Labels "io.cuchi.release"}} {{range .Mounts}}{{if eq .Destination "/config.json"}}{{.Type}} {{.RW}} {{.Source}}{{end}}{{end}}' "$backend_id")
[[ $mount == "$release bind false $file" ]] || finish configuration

# Use only the single unlabelled technical identity. Never copy a server-side
# stream, outbound, resolver, certificate, or listener into the local client.
config=$(python3 -I -S - "$file" "$domain" "$template" "${egress:-warp}" <<'PY'
import json, os, re, sys
with open(sys.argv[1], "rb") as f:
    server = json.load(f)
inbound, = server["inbounds"]
stream = inbound["streamSettings"]
if inbound["protocol"] != "vless":
    sys.exit(1)
if sys.argv[4].startswith("outbound:"):
    deny, tunnel = server["outbounds"]
    endpoint, = tunnel["settings"]["peers"]
    if (deny != {"protocol": "blackhole", "tag": "deny"} or
        tunnel["protocol"] != "wireguard" or tunnel["tag"] != "outbound" or
        endpoint["endpoint"] != sys.argv[4].split(":", 1)[1] + ":51820"):
        sys.exit(1)
clients = inbound["settings"]["clients"]
peer, = (u for u in clients if "email" not in u)
if (sum(u["id"] == peer["id"] for u in clients) != 1 or
    not re.fullmatch(r"[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}", peer["id"])):
    sys.exit(1)
client = json.loads(sys.argv[3])
inbound_client, = client["inbounds"]
inbound_client["settings"] = {"udp": True, "ip": "127.0.0.1"}
outbound, = client["outbounds"]
outbound["settings"]["vnext"][0]["users"][0]["id"] = peer["id"]
if sys.argv[2]:
    site = stream["xhttpSettings"]
    if (set(peer) != {"id"} or inbound["port"] != 8081 or
        stream["network"] != "xhttp" or stream["security"] != "none" or
        site["host"] != sys.argv[2] or site["mode"] != "packet-up" or
        not re.fullmatch(r"/[0-9a-f]{16}/", site["path"])):
        sys.exit(1)
    outbound["streamSettings"]["xhttpSettings"]["path"] = site["path"]
else:
    reality = stream["realitySettings"]
    sni, = reality["serverNames"]
    short, = reality["shortIds"]
    with open(os.path.join(os.path.dirname(sys.argv[1]), "public-key")) as f:
        public = f.read(48).strip()
    if (set(peer) != {"id","flow"} or peer["flow"] != "xtls-rprx-vision" or
        inbound["port"] != 8443 or stream["network"] != "raw" or stream["security"] != "reality" or
        not re.fullmatch(r"[a-z0-9.-]{1,253}", sni) or
        not re.fullmatch(r"[0-9a-f]{16}", short) or
        not re.fullmatch(r"[A-Za-z0-9_-]{43}", public)):
        sys.exit(1)
    outbound["streamSettings"]["realitySettings"].update(serverName=sni, shortId=short, password=public)
print(json.dumps(client))
PY
) || finish configuration

# Feed the client over stdin. No profile on disk, in argv, Docker metadata or
# container logs. The attached launcher is bounded even after loss of SSH.
created=$(docker_local create --rm --pull=never -i --network "container:$site_id" \
    --label "io.cuchi.xhttp-health=$id" --user 65532:65532 --cap-drop ALL \
    --security-opt no-new-privileges --read-only --log-driver none \
    --memory=128m --memory-swap=128m --env GOMEMLIMIT=80MiB --pids-limit=64 \
    "$image" run -c stdin:)
[[ $created =~ ^[a-f0-9]{64}$ ]] || finish management
cid=$created
printf '%s' "$config" | timeout -k 2 32 docker start -a -i "$cid" >/dev/null 2>&1 &
launcher=$!
unset config
# A listener on the shared loopback might belong to someone else. Wait for
# this exact process to own the socket before sending any request.
ready=false
for _ in {1..25}; do
    kill -0 "$launcher" || break
    pid=$(docker_local container inspect -f '{{.State.Pid}}' "$cid") || break
    if [[ $pid =~ ^[1-9][0-9]*$ ]] && nsenter -n -t "$pid" ss -H -ltnp 'sport = :1080' | grep -Fq "pid=$pid,"; then
        ready=true
        break
    fi
    sleep 0.2
done
$ready || finish management
# XRAY_EGRESS
if [[ $egress == outbound:* ]]; then
    if check_egress; then verdict=outbound_ok; else verdict=outbound_data; fi
    state=$(docker_local container inspect -f '{{.State.Running}} {{.State.Pid}}' "$cid") || finish management
    [[ $state == "true $pid" ]] || finish management
    finish "$verdict"
fi
warp_dns() {
    nsenter -n -t "$pid" python3 -I -S - <<'PY'
# WARP_DNS
PY
}
warp_fetch() {
    nsenter -n -t "$pid" curl -q --noproxy '' --socks5-hostname 127.0.0.1:1080 \
        --proto '=https' --silent --max-time 8 --connect-timeout 5 --max-filesize 4096 \
        --write-out '\n%{http_code}' "$1"
}
# WARP_CONTROLS
report=$(warp_controls) || finish management
# A failed or killed local client is not evidence that the tunnel is down.
state=$(docker_local container inspect -f '{{.State.Running}} {{.State.Pid}}' "$cid") || finish management
[[ $state == "true $pid" ]] || finish management
# WARP_METRICS
counters=$(warp_metrics "$backend_id" xhttp) || counters=
if [[ -n $counters ]]; then report+=$'\n'"$counters"; fi
result=report
