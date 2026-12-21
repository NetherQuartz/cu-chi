# Bash library. Render a single transaction for nft -c -f and nft -f. The
# caller validates and canonicalizes IP addresses before sending them to SSH.
render_firewall() {
    local ssh=$1 source=$2 xray=$3 awg=$4 internal=$5 old=${6:-0} previous=${7:-any}
    local port ip match i
    local -a redirect=() allow=() ports=("$ssh" "$old") sources=("$source" "$previous")
    for port in "$ssh" "$internal" "$old" "$xray" "$awg"; do
        [[ $port =~ ^(0|[1-9][0-9]{0,4})$ ]] && (( port <= 65535 )) || return 1
    done
    (( ssh && internal )) || return 1
    (( !xray || (xray != ssh && xray != internal && xray != old) )) || return 1
    for i in 0 1; do
        port=${ports[i]}
        ip=${sources[i]}
        (( port )) || continue
        case "$ip" in
            any) match="" ;;
            *:*) [[ $ip =~ ^[0-9a-fA-F:]+$ ]] || return 1
                 match="ip6 saddr $ip " ;;
            *)   [[ $ip =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] || return 1
                 match="ip saddr $ip " ;;
        esac
        if (( port != internal )); then
            redirect+=("fib daddr type local ${match}tcp dport $port redirect to :$internal")
        fi
        allow+=("${match}tcp dport $internal ct original proto-dst $port accept")
    done

    # add succeeds if the table already exists. Delete and recreate only
    # this table in the same transaction, leaving Docker and operator rules intact.
    cat <<'NFT'
add table inet cuchi_guard
delete table inet cuchi_guard
table inet cuchi_guard {
    chain ssh_redirect {
        type nat hook prerouting priority -101; policy accept;
NFT
    if (( ${#redirect[@]} )); then printf '        %s\n' "${redirect[@]}"; fi
    cat <<'NFT'
    }
    chain input {
        type filter hook input priority -1; policy drop;
        iifname "lo" accept
        ct state established,related accept
        # ICMP and ICMPv6, including path MTU and neighbour discovery.
        meta l4proto { 1, 58 } accept
        meta nfproto ipv4 udp sport 67 udp dport 68 accept
        meta nfproto ipv6 udp sport 547 udp dport 546 accept
NFT
    printf '        %s\n' "${allow[@]}"
    # Docker's userland proxy (e.g. IPv6 host to IPv4 container) uses INPUT.
    if (( xray )); then echo "        tcp dport $xray ct original proto-dst $xray accept"; fi
    if (( awg )); then echo "        udp dport $awg ct original proto-dst $awg accept"; fi
    cat <<'NFT'
    }
    chain forward {
        type filter hook forward priority -1; policy drop;
        ct state established,related accept
        iifname "docker0" accept
        iifname "br-*" accept
NFT
    # Docker DNAT runs before FORWARD. Check both the published port and
    # the real container listener to reject alternate and direct-routed ports.
    if (( xray )); then echo "        ct status dnat tcp dport 8443 ct original proto-dst $xray accept"; fi
    if (( awg )); then echo "        ct status dnat udp dport 51820 ct original proto-dst $awg accept"; fi
    cat <<'NFT'
    }
}
NFT
}
