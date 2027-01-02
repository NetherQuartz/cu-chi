# Check proxied DNS, TLS and the selected exit through the same client.
check_egress() {
    local trace observed ip
    local -a proxy=(nsenter -n -t "$pid" curl -q --noproxy '' --socks5-hostname 127.0.0.1:1080 --fail --silent --proto '=https' --max-time 10)
    if [[ $egress == warp ]]; then
        trace=$("${proxy[@]}" --max-time 5 --max-filesize 4096 https://1.1.1.1/cdn-cgi/trace) ||
            trace=$("${proxy[@]}" --max-time 5 --max-filesize 4096 https://1.0.0.1/cdn-cgi/trace) || return 1
        grep -Eq '^warp=(on|plus)$' <<<"$trace" || return 1
    elif [[ $egress == outbound:* ]]; then
        # A domain request checks tunnel DNS. If the IP service is down,
        # try numeric traces too. Never accept a contradictory address.
        if observed=$("${proxy[@]}" --max-time 5 --max-filesize 4096 https://checkip.amazonaws.com/); then
            [[ $observed == "${egress#outbound:}" ]] || return 1
            # The authenticated domain response already checked DNS and TLS.
            return 0
        else
            observed=
            for ip in 1.1.1.1 1.0.0.1; do
                trace=$("${proxy[@]}" --max-time 4 --max-filesize 4096 "https://$ip/cdn-cgi/trace") || continue
                observed=$(sed -n 's/^ip=//p' <<<"$trace")
                [[ -z $observed ]] || break
            done
            [[ $observed == "${egress#outbound:}" ]] || return 1
        fi
    fi
    "${proxy[@]}" https://example.org/ >/dev/null
}
