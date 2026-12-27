# POSIX sh on the AWG client and bash in the XHTTP probe. Only emit
# allowlisted outcomes and validated addresses. Never forward a response body.
warp_ipv4() {
    printf '%s\n' "$1" | awk -F. 'NF==4 && /^[0-9.]+$/ {
        for(i=1;i<=4;i++) if(length($i)>3 || $i=="" || $i>255) exit 1
        good=1
    } END {if(!good || NR!=1) exit 1}'
}

warp_http() {
    nl='
'
    rc=0
    answer=$(warp_fetch "$2") || rc=$?
    status=invalid
    code=${answer##*"$nl"}
    body=${answer%"$nl"*}
    case "$rc" in
        0)
            case "$code" in
                "$3")
                    case "$1" in
                        trace|trace_alt)
                            mode=$(printf '%s\n' "$body" | grep '^warp=' || :)
                            case "$mode" in
                                warp=off) status=off ;;
                                warp=on|warp=plus)
                                    ip=$(printf '%s\n' "$body" | sed -n 's/^ip=//p')
                                    if warp_ipv4 "$ip"; then status=$ip; fi ;;
                            esac ;;
                        aws)
                            ip=$(printf '%s' "$body")
                            if warp_ipv4 "$ip"; then status=$ip; fi ;;
                        apple) if printf '%s\n' "$body" | grep -Eiq '<body>[[:space:]]*Success[[:space:]]*</body>'; then status=ok; fi ;;
                        google) if [ -z "$body" ]; then status=ok; fi ;;
                        numeric) status=ok ;;
                    esac ;;
                [1-5][0-9][0-9]) status="http_$code" ;;
            esac ;;
        6) status=dns ;;
        7|52|55|56) status=connect ;;
        28) status=timeout ;;
        35|51|60|83|90|91) status=tls ;;
        97) status=proxy ;;
        8|16|18|47|63|80|92|95|96) status=invalid ;;
        # Broken probe, missing binary, CA store or namespace. A local
        # fault must never contribute to a restart decision.
        *) return 1 ;;
    esac
    printf '%s=%s\n' "$1" "$status"
}

warp_controls() {
    for tool in grep sed awk curl; do command -v "$tool" >/dev/null || return 1; done
    warp_dns & jobs=$!
    warp_http trace https://1.1.1.1/cdn-cgi/trace 200 & jobs="$jobs $!"
    warp_http trace_alt https://1.0.0.1/cdn-cgi/trace 200 & jobs="$jobs $!"
    # Numeric, authenticated HTTPS outside the Cloudflare network. Its
    # success proves reachability, never that the exit is actually WARP.
    warp_http numeric 'https://8.8.8.8/resolve?name=example.com&type=A' 200 & jobs="$jobs $!"
    warp_http aws https://checkip.amazonaws.com/ 200 & jobs="$jobs $!"
    warp_http google https://connectivitycheck.gstatic.com/generate_204 204 & jobs="$jobs $!"
    warp_http apple https://www.apple.com/library/test/success.html 200 & jobs="$jobs $!"
    failed=0
    for job in $jobs; do wait "$job" || failed=1; done
    return "$failed"
}
