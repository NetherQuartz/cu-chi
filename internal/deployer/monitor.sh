set -euo pipefail
export LC_ALL=C
exec 9>/run/lock/cuchi-awg.lock
flock -w 2 9
printf 'BOOT %s\n' "$(cat /proc/sys/kernel/random/boot_id)"
awk '/^cpu / {total=0;for(i=2;i<=9;i++)total+=$i;printf "CPU %.0f %.0f\n",total,$5+$6} /^cpu[0-9]+ /{n++} END{print "CORES " n}' /proc/stat
awk '/^MemTotal:/{t=$2} /^MemAvailable:/{a=$2} END{printf "MEM %.0f %.0f\n",t*1024,(t-a)*1024}' /proc/meminfo
df -B1 --output=size,used / | awk 'NR==2{print "DISK " $1 " " $2}'
awk '{print "UPTIME " $1}' /proc/uptime
iface=$(ip -o -4 route show default | awk 'NR==1{for(i=1;i<=NF;i++)if($i=="dev"){print $(i+1);exit}}')
[[ "$iface" =~ ^[a-zA-Z0-9_.:-]{1,64}$ ]]
printf 'NET %s %s %s\n' "$iface" "$(cat "/sys/class/net/$iface/statistics/rx_bytes")" "$(cat "/sys/class/net/$iface/statistics/tx_bytes")"
if [ "$(docker inspect -f '{{ index .Config.Labels "io.cuchi.server" }}' cuchi-awg 2>/dev/null)" = "$1" ] && [ "$(docker inspect -f '{{.State.Running}}' cuchi-awg)" = true ]; then
 epoch=$(docker inspect -f '{{.State.StartedAt}}' cuchi-awg)
 # These selectors never output private or preshared keys, unlike `show dump`.
 if transfers=$(docker exec cuchi-awg awg show awg0 transfer) && handshakes=$(docker exec cuchi-awg awg show awg0 latest-handshakes); then
  printf 'TUNNEL 1\nEPOCH %s\n' "$epoch"
  [ -z "$transfers" ] || printf '%s\n' "$transfers" | awk '{print "PEER " $1 " " $2 " " $3}'
  [ -z "$handshakes" ] || printf '%s\n' "$handshakes" | awk '{print "HANDSHAKE " $1 " " $2}'
 else printf 'TUNNEL 0\n'; fi
else printf 'TUNNEL 0\n'; fi
# Pin the verified container ID so a concurrent rename cannot redirect docker exec.
xray_id=
for owner in io.cuchi.xray io.cuchi.xhttp; do
 if info=$(docker inspect -f "{{.Id}} {{.State.Running}} {{index .Config.Labels \"$owner\"}}" cuchi-xray 2>/dev/null) &&
    [[ ${info#* } == "true $1" ]]; then
  xray_id=${info%% *}
  break
 fi
done
if [[ -n $xray_id ]]; then printf 'XRAY 1\n'; else printf 'XRAY 0\n'; fi
if [ "$(docker inspect -f '{{.State.Running}} {{index .Config.Labels "io.cuchi.xhttp"}}' cuchi-site 2>/dev/null)" = "true $1" ]; then
 printf 'SITE 1\n'
else printf 'SITE 0\n'; fi
printf 'END\n'

# Per-user counters are optional. Older deployments have no local stats service.
# Release the AWG lock before querying Xray. Never reset counters on read.
exec 9>&-
if [[ -n $xray_id ]] &&
   meta=$(timeout -k 1 2 docker inspect -f '{{.State.StartedAt}} {{index .Config.Labels "io.cuchi.activity"}}' "$xray_id" 2>/dev/null) &&
   [[ ${meta#* } == 1 ]] &&
   stats=$(timeout -k 1 4 docker exec "$xray_id" /usr/local/bin/xray api statsquery --server="$2" -timeout 2 -pattern 'user>>>' 2>/dev/null | head -c 1048576); then
 printf 'XRAY_STATS %s\n%s\n' "${meta%% *}" "$stats"
fi
