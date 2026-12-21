# Called after hardening-firewall.sh. Arguments are fixed and validated by Go.
set -euo pipefail
umask 077
action=$1 id=$2 token=$3
base=/etc/cu-chi-guard
work=/run/cu-chi-guard
unit=/etc/systemd/system/cu-chi-guard.service
timer="cu-chi-rollback-$token"
fail() { echo "CUCHI_ERROR_guard_$1"; exit 1; }
[[ $(id -u) == 0 ]] || fail prerequisites
[[ $token =~ ^[0-9a-f-]{36}$ && $id =~ ^[0-9a-f-]{36}$ ]] || fail prerequisites
exec 8>/run/lock/cu-chi-guard.lock
flock -w 10 8 || fail busy

# The first line is a receipt, atomically committed with the boot rules.
if [[ -f $base/active.nft ]]; then
    read -r mark owner saved mode port source original < "$base/active.nft"
    [[ $mark == '#' && ( $owner == "$id" || $mode == off ) ]] || fail owner
    if [[ $owner == "$id" && $saved == "$token" ]]; then
        nft list tables >/dev/null || fail drift
        if [[ $mode == on ]]; then
            nft list table inet cuchi_guard >/dev/null || fail drift
        else
            if nft list table inet cuchi_guard >/dev/null 2>&1; then fail drift; fi
        fi
        echo "CUCHI_COMMITTED $source"
        exit 0
    fi
fi
if [[ $action == status ]]; then echo CUCHI_UNCOMMITTED; exit 0; fi
if [[ $action == abort ]]; then
    if [[ -f $work/token && $(cat "$work/token") == "$token" ]]; then
        # The rollback program takes the same lock.
        flock -u 8
        /bin/bash "$base/rollback" "$token"
    fi
    echo CUCHI_ABORTED
    exit 0
fi
if [[ $action == stage ]]; then
    enabled=$4 new=$5 peer=$6 xray=$7 awg=$8 internal=$9 old=${10} previous=${11} was=${12}
    # shellcheck disable=SC1091
    . /etc/os-release
    [[ $ID == ubuntu && ( $VERSION_ID == 24.04 || $VERSION_ID == 26.04 ) ]] || fail prerequisites
    command -v systemd-run >/dev/null || fail prerequisites
    command -v ss >/dev/null || fail prerequisites
    [[ ! -e $work/token ]] || fail busy
    if [[ -e $unit ]] && ! grep -Fxq '# Managed by Cu Chi guard v1' "$unit"; then fail owner; fi
    if [[ $was == on ]]; then
        [[ ${mode:-} == on && $port == "$old" && $source == "$previous" && $original == "$internal" ]] || fail drift
    elif [[ ${mode:-} == on ]]; then fail drift
    fi
    if [[ $enabled == on ]]; then
        if command -v ufw >/dev/null && LC_ALL=C ufw status | grep '^Status: active' >/dev/null; then fail conflict; fi
        if systemctl is-active --quiet firewalld; then fail conflict; fi
        if [[ $new != "$internal" ]]; then
            sockets=$(ss -H -ltn "sport = :$new") || fail prerequisites
            [[ -z $sockets ]] || fail port
        fi
    fi
    if ! command -v nft >/dev/null; then
        export DEBIAN_FRONTEND=noninteractive
        apt-get -o DPkg::Lock::Timeout=60 update >/dev/null || fail prerequisites
        apt-get -o DPkg::Lock::Timeout=60 install -y --no-install-recommends nftables >/dev/null || fail prerequisites
    fi
    nft list tables >/dev/null || fail prerequisites
    if nft list table inet cuchi_guard >/dev/null 2>&1; then
        [[ $was == on ]] || fail owner
    elif [[ $was == on ]]; then fail drift
    fi
    install -d -m 700 "$base" "$work"
    render_firewall "$new" "$peer" "$xray" "$awg" "$internal" "$old" "$previous" > "$work/trial.nft"
    echo "# $id $token $enabled $new $peer $internal" > "$work/next.nft"
    if [[ $enabled == on ]]; then
        render_firewall "$new" "$peer" "$xray" "$awg" "$internal" >> "$work/next.nft"
        nft -c -f "$work/next.nft" || fail rules
    fi
    nft -c -f "$work/trial.nft" || fail rules

    # Reboot before commit restores the last confirmed state. Only the
    # transaction-owned table is touched. Never flush the system ruleset.
    cat > "$base/rollback.new" <<'ROLLBACK'
set -eu
base=/etc/cu-chi-guard
work=/run/cu-chi-guard
exec 9>/run/lock/cu-chi-guard.lock
flock -w 30 9
[[ -f $work/token && $(cat "$work/token") == "$1" ]] || exit 0
if [[ -f $base/active.nft ]] && grep -q '^# [0-9a-f-]* [0-9a-f-]* on ' "$base/active.nft"; then
    nft -f "$base/active.nft"
elif nft list table inet cuchi_guard >/dev/null 2>&1; then
    nft delete table inet cuchi_guard
fi
rm -f "$work/token" "$work/final"
ROLLBACK
    mv -f "$base/rollback.new" "$base/rollback"
    cat > "$unit.new" <<'UNIT'
# Managed by Cu Chi guard v1
[Unit]
Description=Cu Chi VPS ingress policy
DefaultDependencies=no
After=local-fs.target systemd-modules-load.service nftables.service
Before=network-pre.target docker.service shutdown.target
Wants=network-pre.target
Conflicts=shutdown.target
ConditionPathExists=/etc/cu-chi-guard/active.nft

[Service]
Type=oneshot
ExecStart=/usr/sbin/nft -f /etc/cu-chi-guard/active.nft
RemainAfterExit=yes

[Install]
WantedBy=sysinit.target
UNIT
    chmod 644 "$unit.new"
    mv -f "$unit.new" "$unit"
    systemctl daemon-reload || fail prerequisites
    systemctl enable cu-chi-guard.service >/dev/null || fail prerequisites
    systemd-run --quiet --collect --unit="$timer" --on-active=120s --timer-property=AccuracySec=1s \
        /bin/bash "$base/rollback" "$token" || fail prerequisites
    rm -f "$work/final"
    echo "$token" > "$work/token"
    nft -f "$work/trial.nft" || fail rules
    echo CUCHI_STAGED
    exit 0
fi
[[ -f $work/token && $(cat "$work/token") == "$token" ]] || fail expired
systemctl is-active --quiet "$timer.timer" || fail expired
read -r mark owner saved mode port source original < "$work/next.nft"
[[ $mark == '#' && $owner == "$id" && $saved == "$token" ]] || fail expired
case "$action" in
    finalize)
        if [[ $mode == on ]]; then nft -f "$work/next.nft" || fail rules
        else nft delete table inet cuchi_guard || fail rules
        fi
        touch "$work/final"
        echo CUCHI_FINAL
        ;;
    commit)
        [[ -f $work/final ]] || fail expired
        install -m 600 "$work/next.nft" "$base/active.new"
        mv -f "$base/active.new" "$base/active.nft"
        rm -f "$work/token" "$work/final"
        systemctl stop "$timer.timer" >/dev/null 2>&1 || true
        echo "CUCHI_COMMITTED $source"
        ;;
    *) fail prerequisites ;;
esac
