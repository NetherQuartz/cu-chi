# Capture namespace counters before releasing the remote lock. Missing
# kernel counters are optional and must not turn a good check into a fault.
warp_metrics() {
    local target=$1 runtime_pid
    runtime_pid=$(timeout 3 docker inspect -f '{{.State.Pid}}' "$target") || return 0
    [[ $runtime_pid =~ ^[1-9][0-9]*$ ]] || return 0
    local net=/proc/$runtime_pid/net
    if [[ -r $net/snmp ]]; then
        awk '/^Udp:/ && !header {for(i=2;i<=NF;i++) col[$i]=i; header=1; next}
             /^Udp:/ && header {
                if (col["InErrors"]) print "udp_in_errors=" $(col["InErrors"])
                if (col["RcvbufErrors"]) print "udp_buffer_errors=" $(col["RcvbufErrors"])
                exit
             }' "$net/snmp" || :
    fi
    if [[ -r $net/dev ]]; then
        awk -v mode="$2" '$1=="eth0:" {
            print "rx_dropped=" $5; print "tx_dropped=" $13
            if (mode=="xhttp") {print "rx_bytes=" $2; print "tx_bytes=" $10}
        }' "$net/dev" || :
    fi
    if [[ $2 == awg ]]; then
        # Never pass peer identifiers, configuration or raw output to SSH.
        timeout 3 docker exec "$target" wg show warp0 latest-handshakes |
            awk -v now="$(date +%s)" 'NR==1 && NF==2 && $2>0 && $2<=now {print "handshake_age_seconds=" (now-$2)}' || :
        timeout 3 docker exec "$target" wg show warp0 transfer |
            awk 'NR==1 && NF==3 {print "rx_bytes=" $2; print "tx_bytes=" $3}' || :
    fi
}
