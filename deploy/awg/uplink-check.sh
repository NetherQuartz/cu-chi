# Shared by the disposable AWG deployment probe and both gateway uplinks.
# Source binding selects the protected route. Numeric targets and a fixed
# test name keep host resolvers, proxies and user activity out of the checks.
uplink_resolve() {
 dig -4 -b "$1" "@$2" example.com. A +short +time=3 +tries=1 2>/dev/null |
  grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$'
}

uplink_dns() {
 uplink_resolve "$1" 1.1.1.1 & primary=$!
 uplink_resolve "$1" 8.8.8.8 & google=$!
 uplink_resolve "$1" 1.0.0.1 & secondary=$!
 resolved=false
 for job in "$primary" "$google" "$secondary"; do
  if wait "$job"; then resolved=true; fi
 done
 "$resolved"
}

uplink_fetch() {
 response=$(curl -q --noproxy '*' -4 --interface "$1" --proto '=https' --fail --silent \
  --max-filesize 4096 --connect-timeout 3 --max-time 8 --write-out '\n%{http_code}' \
  ${4:+--resolve "$4"} "$2") || return 1
 nl='
'
 [ "${response##*"$nl"}" = 200 ] || return 1
 case "$3" in
  outbound:*)
   body=${response%"$nl"*}
   if [ "$2" = https://checkip.amazonaws.com/ ]; then
    observed=$(printf '%s' "$body")
   else
    observed=$(printf '%s\n' "$body" | sed -n 's/^ip=//p')
   fi
   [ -n "$observed" ] || return 1
   [ "$observed" = "${3#outbound:}" ] || return 2
   return 0 ;;
 esac
 if [ "$2" = 'https://8.8.8.8/resolve?name=example.com&type=A' ]; then
  printf '%s\n' "$response" | grep -Eq '"Status"[[:space:]]*:[[:space:]]*0[,}]'
  return
 fi
 if printf '%s\n' "$response" | grep -qx 'warp=off'; then
  [ "$3" != warp ] || return 2
  return 0
 fi
 printf '%s\n' "$response" | grep -Eq '^warp=(on|plus)$'
}

uplink_aws() {
 # Never ask Docker's resolver for the test destination.
 for resolver in 1.1.1.1 8.8.8.8 1.0.0.1; do
  addr=$(dig -4 -b "$1" "@$resolver" checkip.amazonaws.com. A +short +time=2 +tries=1 2>/dev/null |
   awk '/^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/ {print; exit}')
  if [ -n "$addr" ]; then
   uplink_fetch "$1" https://checkip.amazonaws.com/ "$2" "checkip.amazonaws.com:443:$addr"
   return
  fi
 done
 return 1
}

uplink_https() {
 uplink_fetch "$1" https://1.1.1.1/cdn-cgi/trace "$2" & primary=$!
 uplink_fetch "$1" https://1.0.0.1/cdn-cgi/trace "$2" & secondary=$!
 jobs="$primary $secondary"
 case "$2" in
  outbound:*)
   uplink_aws "$1" "$2" &
   jobs="$jobs $!" ;;
  warp) ;;
  direct)
  # The gateway may use a direct server. It checks HTTPS reachability,
  # while a WARP deployment must always get explicit trace confirmation.
  uplink_fetch "$1" 'https://8.8.8.8/resolve?name=example.com&type=A' "$2" &
  jobs="$jobs $!" ;;
  *) return 1 ;;
 esac
 success=false
 off=false
 for job in $jobs; do
  if wait "$job"; then success=true; elif [ "$?" = 2 ]; then off=true; fi
 done
 if "$off"; then return 2; fi
 "$success"
}
