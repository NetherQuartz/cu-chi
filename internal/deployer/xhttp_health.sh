# Read the committed release on the VPS. No user credentials leave the host.
set -euo pipefail
umask 077
exec 2>/dev/null
id=$1 revision=$2 image=$3 web_image=$4 domain=$5 template=$6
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
    printf 'XHTTP_HEALTH_%s\n' "$result"
}
trap cleanup EXIT
trap 'exit 1' INT TERM HUP
exec 9>/run/lock/cuchi-xray.lock
flock -n -E 75 9 || { [[ $? == 75 ]] && finish skipped; finish management; }
[[ ! -e $base/pending ]] || finish skipped
[[ -f $base/current && ! -L $base/current ]] || finish configuration
read -r release deployed extra < "$base/current" || finish configuration
[[ $release =~ ^release\.[a-zA-Z0-9]{8}$ && $deployed =~ ^[0-9]+$ && -z $extra ]] || finish configuration
[[ $deployed == "$revision" ]] || finish skipped
file="$base/$release/server.json"
[[ -f $file && ! -L $file && ! -L $base/$release ]] || finish configuration
for cmd in python3 docker nsenter ss curl; do command -v "$cmd" >/dev/null || finish management; done

# Verify ownership, pinned local images, network, running state and backend
# receipt before reading the file. Caddy can span multiple backend revisions.
owner=$(docker_local network inspect -f '{{index .Labels "io.cuchi.xhttp"}}' "$network")
[[ $owner == "$id" ]] || finish configuration
verify_runtime() {
    local digest meta
    digest=$(docker_local image inspect -f '{{.Id}}' "$2")
    meta=$(docker_local container inspect -f '{{index .Config.Labels "io.cuchi.xhttp"}} {{.Image}} {{.HostConfig.NetworkMode}} {{.State.Running}}' "$1")
    [[ $meta == "$id $digest $network true" ]] || finish configuration
}
site_id=$(docker_local container inspect -f '{{.Id}}' "$site")
backend_id=$(docker_local container inspect -f '{{.Id}}' "$backend")
verify_runtime "$site_id" "$web_image"
verify_runtime "$backend_id" "$image"
mount=$(docker_local container inspect -f '{{index .Config.Labels "io.cuchi.release"}} {{range .Mounts}}{{if eq .Destination "/config.json"}}{{.Type}} {{.RW}} {{.Source}}{{end}}{{end}}' "$backend_id")
[[ $mount == "$release bind false $file" ]] || finish configuration

# Use only the single unlabelled technical identity. Never copy a server-side
# stream, outbound, resolver, certificate, or listener into the local client.
config=$(python3 -I -S - "$file" "$domain" "$template" <<'PY'
import json, re, sys
with open(sys.argv[1], "rb") as f:
    server = json.load(f)
inbound, = server["inbounds"]
stream = inbound["streamSettings"]
site = stream["xhttpSettings"]
if (inbound["protocol"] != "vless" or inbound["port"] != 8081 or
    stream["network"] != "xhttp" or stream["security"] != "none" or
    site["host"] != sys.argv[2] or site["mode"] != "packet-up" or
    not re.fullmatch(r"/[0-9a-f]{16}/", site["path"])):
    sys.exit(1)
clients = inbound["settings"]["clients"]
peer, = (u for u in clients if "email" not in u)
if (set(peer) != {"id"} or sum(u["id"] == peer["id"] for u in clients) != 1 or
    not re.fullmatch(r"[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}", peer["id"])):
    sys.exit(1)
client = json.loads(sys.argv[3])
outbound, = client["outbounds"]
outbound["settings"]["vnext"][0]["users"][0]["id"] = peer["id"]
outbound["streamSettings"]["xhttpSettings"]["path"] = site["path"]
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
proxy=(nsenter -n -t "$pid" curl -q --noproxy '' --socks5-hostname 127.0.0.1:1080
       --proto '=https' --silent --fail --max-time 8 --connect-timeout 5 --write-out $'\n%{http_code}')
check() {
    local trace mode code
    trace=$("${proxy[@]}" --max-filesize 4096 https://1.1.1.1/cdn-cgi/trace) || return 1
    [[ ${trace##*$'\n'} == 200 ]] || return 1
    mode=$(grep '^warp=' <<<"$trace") || return 1
    case "$mode" in
        warp=off) result=off; return 0 ;;
        warp=on|warp=plus) ;;
        *) return 1 ;;
    esac
    code=$("${proxy[@]}" --max-filesize 131072 -o /dev/null https://example.org/) || return 1
    [[ $code == $'\n200' ]] || return 1
    result=ok
}
check || result=data
# A failed or killed local client is not evidence that the tunnel is down.
state=$(docker_local container inspect -f '{{.State.Running}} {{.State.Pid}}' "$cid") || finish management
[[ $state == "true $pid" ]] || finish management
