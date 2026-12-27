# POSIX sh on the AWG client and bash in the XHTTP probe. The caller supplies
# warp_fetch, always bound to its synthetic tunnel. No response body or
# arbitrary text from a remote service is sent to the portal.
warp_body() {
    nl='
'
    answer=$(warp_fetch "$1") || {
        # A network, HTTP or TLS failure is an observation. A missing
        # executable, failed nsenter, invalid interface or broken CA store
        # is a probe fault and must not count towards automatic recovery.
        case $? in
            6|7|8|16|18|22|28|35|47|51|52|55|56|60|63|80|83|90|91|92|95|96|97) return 1 ;;
            *) return 2 ;;
        esac
    }
    [ "${answer##*"$nl"}" = "$2" ] || return 1
    printf '%s' "${answer%"$nl"*}"
}
warp_ipv4() {
    case "$1" in ''|*[!0-9.]*) return 1;; esac
    printf '%s\n' "$1" | grep -Eq '^([0-9]{1,3}\.){3}[0-9]{1,3}$'
}
warp_trace() {
    trace=$(warp_body https://1.1.1.1/cdn-cgi/trace 200) || return
    mode=$(printf '%s\n' "$trace" | grep '^warp=') || return 1
    case "$mode" in
        warp=off) printf 'trace=off\n'; return 0 ;;
        warp=on|warp=plus) ;;
        *) return 1 ;;
    esac
    address=$(printf '%s\n' "$trace" | sed -n 's/^ip=//p')
    warp_ipv4 "$address" || return 1
    printf 'trace=%s\n' "$address"
}
warp_aws() {
    address=$(warp_body https://checkip.amazonaws.com/ 200) || return
    warp_ipv4 "$address" || return 1
    printf 'aws=%s\n' "$address"
}
warp_google() {
    body=$(warp_body https://connectivitycheck.gstatic.com/generate_204 204) || return
    [ -z "$body" ] || return 1
    printf 'google=1\n'
}
warp_apple() {
    body=$(warp_body https://www.apple.com/library/test/success.html 200) || return
    printf '%s\n' "$body" | grep -Eiq '<body>[[:space:]]*Success[[:space:]]*</body>' || return
    printf 'apple=1\n'
}
warp_record() {
    "$1" || { [ "$?" = 1 ] && printf '%s\n' "$2"; }
}
warp_controls() {
    for tool in grep sed curl; do command -v "$tool" >/dev/null || return 1; done
    warp_record warp_trace trace=- &
    trace_job=$!
    warp_record warp_aws aws=- &
    aws_job=$!
    warp_record warp_google google=0 &
    google_job=$!
    warp_record warp_apple apple=0 &
    apple_job=$!
    status=0
    for job in "$trace_job" "$aws_job" "$google_job" "$apple_job"; do
        wait "$job" || status=1
    done
    return "$status"
}
