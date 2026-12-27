# POSIX sh on the AWG client and bash in the XHTTP probe. The caller supplies
# warp_fetch, always bound to its synthetic tunnel. No response body or
# arbitrary text from a remote service is sent to the portal.
warp_body() {
    nl='
'
    answer=$(warp_fetch "$1") || return 1
    [ "${answer##*"$nl"}" = "$2" ] || return 1
    printf '%s' "${answer%"$nl"*}"
}
warp_ipv4() {
    case "$1" in ''|*[!0-9.]*) return 1;; esac
    printf '%s\n' "$1" | grep -Eq '^([0-9]{1,3}\.){3}[0-9]{1,3}$'
}
warp_trace() {
    trace=$(warp_body https://1.1.1.1/cdn-cgi/trace 200) || return 1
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
    address=$(warp_body https://checkip.amazonaws.com/ 200) || return 1
    warp_ipv4 "$address" || return 1
    printf 'aws=%s\n' "$address"
}
warp_controls() {
    (warp_trace || printf 'trace=-\n') &
    trace_job=$!
    (warp_aws || printf 'aws=-\n') &
    aws_job=$!
    (
        if body=$(warp_body https://connectivitycheck.gstatic.com/generate_204 204) && [ -z "$body" ]; then
            printf 'google=1\n'
        else
            printf 'google=0\n'
        fi
    ) &
    google_job=$!
    (
        if body=$(warp_body https://www.apple.com/library/test/success.html 200) &&
            printf '%s\n' "$body" | grep -Eiq '<body>[[:space:]]*Success[[:space:]]*</body>'; then
            printf 'apple=1\n'
        else
            printf 'apple=0\n'
        fi
    ) &
    apple_job=$!
    wait "$trace_job" "$aws_job" "$google_job" "$apple_job"
}
