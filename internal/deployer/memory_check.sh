#!/bin/bash
# Read-only. Emit counters and a small set of known process classes only.
set -euo pipefail
export LC_ALL=C
owner=$1
[[ $owner =~ ^[0-9a-f-]{36}$ ]]
awk '
  /^MemTotal:/ {t=$2}
  /^MemAvailable:/ {a=$2}
  /^SwapTotal:/ {s=$2}
  /^SwapFree:/ {f=$2}
  END {if (t>0 && a!="" && s!="" && f!="") printf "MEM %.0f %.0f %.0f %.0f\n",t,a,s,f; else exit 1}
' /proc/meminfo
awk '
  $1=="pswpin" {i=$2}
  $1=="pswpout" {o=$2}
  $1=="oom_kill" {k=$2}
  END {if (i!="" && o!="" && k!="") printf "VM %.0f %.0f %.0f\n",i,o,k}
' /proc/vmstat 2>/dev/null || true
awk '
  $2 ~ /^avg10=[0-9]+\.[0-9]+$/ {p[$1]=substr($2,7)*100}
  END {if ("some" in p && "full" in p) printf "PSI %.0f %.0f\n",p["some"],p["full"]}
' /proc/pressure/memory 2>/dev/null || true

# The cgroup path must contain the entire, verified container ID. Never
# follow a free-form path returned by the Docker daemon or the journal.
xray_id=''
caddy_id=''
for name in cuchi-xray cuchi-site; do
 info=$(timeout -k 1 2 docker inspect -f '{{.Id}} {{index .Config.Labels "io.cuchi.xhttp"}}' "$name" 2>/dev/null) || continue
 id=${info%% *}
 [[ $id =~ ^[a-f0-9]{64}$ && $info == "$id $owner" ]] || continue
 if [[ $name == cuchi-xray ]]; then kind=xray; xray_id=$id; else kind=caddy; caddy_id=$id; fi
 cg=/sys/fs/cgroup/system.slice/docker-$id.scope
 [[ -d $cg ]] || cg=/sys/fs/cgroup/docker/$id
 [[ -r $cg/memory.current ]] || continue
 read -r current < "$cg/memory.current" || continue
 read -r limit < "$cg/memory.max" || continue
 read -r peak 2>/dev/null < "$cg/memory.peak" || peak=0
 kills=$(awk '$1=="oom_kill" {print $2}' "$cg/memory.events") || continue
 [[ $current =~ ^[0-9]+$ && $peak =~ ^[0-9]+$ && $kills =~ ^[0-9]+$ && $limit =~ ^(max|[0-9]+)$ ]] || continue
 printf 'CG %s %s %s %s %s\n' "$kind" "$current" "$peak" "$kills" "$limit"
done

# Keep only the last twelve events, plus totals over the available journal.
# A timeout, inaccessible boot or missing kernel records is not a clean boot.
if summary=$(timeout -k 1 7 journalctl -q --no-pager --no-hostname --boot=-1 -o short-unix \
 _TRANSPORT=kernel + _SYSTEMD_UNIT=systemd-oomd.service 2>/dev/null |
 awk -v x="$xray_id" -v c="$caddy_id" '
 function kill_event(source,name,rss) {
   events[n % 12]=sprintf("KILL %.0f %s %s %.0f",int($1),source,name,rss)
   n++
 }
 $1 !~ /^[0-9]+\.[0-9]+$/ {next}
 $2 ~ /^kernel(\[[0-9]+\])?:$/ {
   kernel=1
   if (/I\/O error|EXT4-fs error|Buffer I\/O failure|blk_update_request:.*error/) io++
   if (/blocked for more than [0-9]+ seconds/) hung++
   if (!match($0, /[Oo]ut of memory: Killed process [0-9]+ \(/)) next
   line=substr($0,RSTART+RLENGTH)
   name=substr(line,1,index(line,")")-1)
   if (name=="sshd-session") name="sshd"
   if (name=="apt-get") name="apt"
   if (name !~ /^(xray|caddy|dockerd|sshd|apt|unattended-upgr|systemd-journal|containerd)$/) name="other"
   rss=0
   for(i=3;i<=NF;i++) if ($i ~ /^(anon|file|shmem)-rss:[0-9]+kB,?$/) {
     split($i,f,":"); rss+=f[2]+0
   }
   kill_event("kernel",name,rss)
   oom++
 }
 $2 ~ /^systemd-oomd(\[[0-9]+\])?:$/ && $3=="Killed" && $4 ~ /^\// {
   name="other"
   if (x!="" && index($4,"/docker-" x ".scope")) name="xray"
   if (c!="" && index($4,"/docker-" c ".scope")) name="caddy"
   kill_event("oomd",name,0)
   oomd++
 }
 END {
   if (!kernel) exit 1
   printf "PREV 1 %d %d %d %d\n",oom,oomd,io,hung
   for(i=(n>12?n-12:0);i<n;i++) print events[i % 12]
 }'); then
 printf '%s\n' "$summary"
else
 echo 'PREV 0 0 0 0 0'
fi
echo END
