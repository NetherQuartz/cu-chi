# Dedicated XHTTP nodes only. Never take over a REALITY or unrelated container.
set -euo pipefail
umask 077
id=$1 revision=$2 image=$3 web_image=$4 domain=$5
egress=${6:-direct}
[[ $egress == direct || $egress == warp ]] || exit 1
base="/opt/cu-chi/$id/xhttp"
backend=cuchi-xray
site=cuchi-site
probe=cuchi-xray-probe
network=cuchi-xhttp
fail() { echo "CUCHI_ERROR_$1"; exit 1; }
exec 9>/run/lock/cuchi-xray.lock
flock -w 5 9 || fail xhttp_busy
# shellcheck disable=SC1091
. /etc/os-release
[[ $ID == ubuntu && ( $VERSION_ID == 24.04 || $VERSION_ID == 26.04 ) ]] || fail ubuntu_lts_required
if ! command -v docker >/dev/null || ! command -v curl >/dev/null; then
    export DEBIAN_FRONTEND=noninteractive
    apt-get -o DPkg::Lock::Timeout=120 update >/dev/null
    apt-get -o DPkg::Lock::Timeout=120 install -y docker.io curl ca-certificates >/dev/null
fi
systemctl enable --now docker >/dev/null
docker info >/dev/null
install -m 700 -d "$base"
exists() { docker container inspect "$1" >/dev/null 2>&1; }
for c in "$backend" "$backend-previous" "$site" "$site-previous" "$probe"; do
    if exists "$c"; then
        [[ $(docker inspect -f '{{index .Config.Labels "io.cuchi.xhttp"}}' "$c") == "$id" ]] || fail foreign_container
    fi
done
if ! docker network inspect "$network" >/dev/null 2>&1; then
    docker network create --label "io.cuchi.xhttp=$id" "$network" >/dev/null
fi
[[ $(docker network inspect -f '{{index .Labels "io.cuchi.xhttp"}}' "$network") == "$id" ]] || fail foreign_network
if exists "$probe"; then docker rm -f "$probe" >/dev/null; fi

# A single receipt commits both containers. If a previous worker was
# interrupted, roll back only the containers it actually replaced.
settle() {
    local committed=0 pending=0 c
    if [[ -s $base/current ]]; then read -r committed _ < "$base/current"; fi
    if [[ -s $base/pending ]]; then read -r pending < "$base/pending"; fi
    for c in "$backend" "$site"; do
        if [[ $pending != 0 && $pending != "$committed" ]]; then
            if exists "$c" && [[ $(docker inspect -f '{{index .Config.Labels "io.cuchi.release"}}' "$c") == "$pending" ]]; then
                docker rm -f "$c" >/dev/null || return 1
            fi
            if exists "$c-previous"; then
                docker rename "$c-previous" "$c" || return 1
            fi
            if exists "$c"; then docker start "$c" >/dev/null || return 1; fi
        elif exists "$c-previous"; then
            docker rm -f "$c-previous" >/dev/null || return 1
        fi
    done
    rm -f "$base/pending"
}
settle || fail xhttp_rollback_failed
if [[ -f $base/current ]]; then
    read -r _ last < "$base/current"
    (( last <= revision )) || fail stale_generation
fi
if ! exists "$site" && [[ -n $(ss -H -ltn 'sport = :443') ]]; then fail xhttp_port_busy; fi
stage=$(mktemp -d "$base/release.XXXXXXXX")
release=${stage##*/}
cleanup() {
    set +e
    docker rm -f "$probe" >/dev/null 2>&1
    rm -f "$stage/client.json" "$stage/check.html"
    if ! settle; then echo CUCHI_ERROR_xhttp_rollback_failed; exit 1; fi
    if [[ ! -s $base/current ]] || ! grep -Fq "$release " "$base/current"; then rm -rf "$stage"; fi
}
trap cleanup EXIT
trap 'exit 1' HUP TERM INT
tar --no-same-owner -xf - -C "$stage" server.json client.json Caddyfile index.html
chown 65532:65532 "$stage/"{server.json,client.json,Caddyfile,index.html}
safe=(--user 65532:65532 --cap-drop ALL --security-opt no-new-privileges --read-only
      --label "io.cuchi.xhttp=$id" --label "io.cuchi.release=$release"
      --log-driver json-file --log-opt max-size=5m --log-opt max-file=2)
for img in "$image" "$web_image"; do
    docker image inspect "$img" >/dev/null 2>&1 || docker pull "$img" >/dev/null
done
docker run --rm "${safe[@]}" --network none -v "$stage/server.json:/config.json:ro" "$image" run -test -c /config.json >/dev/null || fail xhttp_runtime_failed

# TLS storage survives restarts, user changes and failed deployment attempts.
# Give Go room to collect before the hard ceiling. These budgets leave
# roughly half a small 2 GiB node for the OS, Docker and transient work.
web_limits=(--memory=384m --memory-swap=384m --env GOMEMLIMIT=256MiB)
backend_limits=(--memory=640m --memory-swap=640m --env GOMEMLIMIT=448MiB)
# Upgrade unrestricted sites once without restarting on every user change.
install -d -o 65532 -g 65532 -m 700 "$base/data"
hash=$(cd "$stage" && { sha256sum Caddyfile index.html; printf '%s\n' "$web_image" "${web_limits[@]}"; } | sha256sum | cut -d' ' -f1)
web="$base/web.$hash"
if [[ ! -d $web ]]; then
    mkdir "$stage/web"
    mv "$stage/Caddyfile" "$stage/index.html" "$stage/web/"
    mv "$stage/web" "$web"
fi
replace_site=true
if exists "$site" && [[ $(docker inspect -f '{{index .Config.Labels "io.cuchi.web"}}' "$site") == "$hash" ]]; then
    replace_site=false
fi
web_args=(--tmpfs "/tmp:rw,noexec,nosuid,size=16m" --tmpfs "/config:rw,noexec,nosuid,uid=65532,gid=65532,size=4m"
    -v "$web/Caddyfile:/etc/caddy/Caddyfile:ro" -v "$web/index.html:/srv/index.html:ro" -v "$base/data:/data")
if $replace_site; then
    docker run --rm "${safe[@]}" "${web_args[@]}" --network none "$web_image" caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile >/dev/null || fail xhttp_site_failed
fi
printf '%s\n' "$release" > "$base/pending.new"
mv "$base/pending.new" "$base/pending"
backup() {
    if exists "$1"; then
        docker rename "$1" "$1-previous"
        docker stop -t 8 "$1-previous" >/dev/null
    fi
}
if $replace_site; then
    backup "$site"
    docker run -d "${safe[@]}" "${web_limits[@]}" --name "$site" --label "io.cuchi.web=$hash" --restart unless-stopped \
        --network "$network" -p 443:8443/tcp "${web_args[@]}" "$web_image" >/dev/null || fail xhttp_site_failed
else
    docker start "$site" >/dev/null
fi
# Verify TLS and the actual document on the published port. Never disable
# certificate verification, even for the first boot.
ready=false
for _ in {1..60}; do
    if curl -q --noproxy '*' --resolve "$domain:443:127.0.0.1" --silent --fail --max-time 4 \
        "https://$domain/" -o "$stage/check.html"; then
        cmp -s "$web/index.html" "$stage/check.html" || fail xhttp_site_failed
        ready=true
        break
    fi
    sleep 2
done
$ready || fail xhttp_tls_failed

backup "$backend"
docker run -d "${safe[@]}" "${backend_limits[@]}" --network "$network" --name "$backend" --label io.cuchi.activity=1 --restart unless-stopped \
    -v "$stage/server.json:/config.json:ro" "$image" run -c /config.json >/dev/null || fail xhttp_runtime_failed
docker run -d "${safe[@]}" --name "$probe" --network "container:$site" \
    -v "$stage/client.json:/config.json:ro" "$image" run -c /config.json >/dev/null || fail xhttp_proxy_failed
pid=$(docker inspect -f '{{.State.Pid}}' "$site")
# A regular domain checks proxied DNS and TLS. For WARP also verify the
# actual public egress through the same XHTTP client before committing.
check_egress() {
    local trace
    local -a proxy=(nsenter -n -t "$pid" curl -q --noproxy '' --socks5-hostname 127.0.0.1:1080 --fail --silent --max-time 10)
    if [[ $egress == warp ]]; then
        trace=$("${proxy[@]}" --max-time 5 --max-filesize 4096 https://1.1.1.1/cdn-cgi/trace) ||
            trace=$("${proxy[@]}" --max-time 5 --max-filesize 4096 https://1.0.0.1/cdn-cgi/trace) || return 1
        grep -Eq '^warp=(on|plus)$' <<<"$trace" || return 1
    fi
    "${proxy[@]}" https://example.org/ >/dev/null
}
verified=false
for _ in {1..5}; do
    if check_egress; then
        verified=true
        break
    fi
    sleep 1
done
if ! $verified; then
    if [[ $egress == warp ]]; then fail warp_egress_failed; fi
    fail xhttp_proxy_failed
fi
printf '%s %s\n' "$release" "$revision" > "$base/current.new"
mv "$base/current.new" "$base/current"
settle || fail xhttp_rollback_failed
for d in "$base"/release.* "$base"/web.*; do
    if [[ $d != "$stage" && $d != "$web" ]]; then rm -rf "$d"; fi
done
echo CUCHI_XHTTP_OK
