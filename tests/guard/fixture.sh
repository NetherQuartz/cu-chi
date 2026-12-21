#!/usr/bin/env bash
# Only run in the --network none disposable container from run.sh.
set -euo pipefail
[[ -e /.dockerenv && -x /test-bin/deployer.test && ! -e /sys/class/net/eth0 ]]
mkdir -p /run/sshd /run/lock /run/guard-test /etc/systemd/system
# No systemd PID 1 in this container. Record the timer command for the test
# to trigger explicitly, and simulate service enablement and timer liveness.
cat > /usr/local/bin/systemd-run <<'STUB'
#!/usr/bin/env bash
set -eu
while [[ $1 == --* ]]; do
    case "$1" in
        --unit=*) unit=${1#--unit=} ;;
        --on-active=*) delay=${1#--on-active=} ;;
    esac
    shift
done
[[ ${delay:-} == 120s && $unit == "cu-chi-rollback-$3" && $1 == /bin/bash && $2 == /etc/cu-chi-guard/rollback ]]
printf '%q ' "$@" > "/run/guard-test/$unit.timer"
STUB
cat > /usr/local/bin/systemctl <<'STUB'
#!/usr/bin/env bash
set -eu
case "$*" in
    daemon-reload) ;;
    'enable cu-chi-guard.service') test -s /etc/systemd/system/cu-chi-guard.service ;;
    'is-active --quiet firewalld') exit 3 ;;
    'is-active --quiet cu-chi-rollback-'*.timer) test -f "/run/guard-test/$3" ;;
    'stop cu-chi-rollback-'*.timer) rm -f "/run/guard-test/$2" ;;
    *) exit 1 ;;
esac
STUB
chmod +x /usr/local/bin/systemctl /usr/local/bin/systemd-run

useradd -m -s /bin/bash portal
echo 'portal ALL=(root) NOPASSWD: ALL' >/etc/sudoers.d/portal
chmod 440 /etc/sudoers.d/portal
ssh-keygen -q -t ed25519 -N '' -f /run/guard-test/host
ssh-keygen -q -t ed25519 -N '' -f /run/guard-test/client
cat > /run/guard-test/sshd_config <<'SSHD'
ListenAddress 192.0.2.1
HostKey /run/guard-test/host
AuthorizedKeysFile /run/guard-test/client.pub
PasswordAuthentication no
KbdInteractiveAuthentication no
UsePAM yes
AllowUsers portal
SSHD
unshare --net sleep 180 &
client=$!
for _ in {1..100}; do
    if [[ $(readlink "/proc/$client/ns/net") != "$(readlink /proc/self/ns/net)" ]]; then break; fi
    sleep 0.02
done
ns=(nsenter -t "$client" -n)
ip link add vps type veth peer name nas netns "$client"
ip addr add 192.0.2.1/24 dev vps
ip link set vps up
"${ns[@]}" ip addr add 192.0.2.2/24 dev nas
"${ns[@]}" ip addr add 192.0.2.3/24 dev nas
"${ns[@]}" ip link set nas up
/usr/sbin/sshd -f /run/guard-test/sshd_config -E /run/guard-test/sshd.log
trap 'if [[ $? != 0 ]]; then tail -40 /run/guard-test/sshd.log; nft list ruleset; fi' EXIT
"${ns[@]}" env CUCHI_TEST_GUARD_FIXTURE=1 /test-bin/deployer.test -test.v -test.run '^TestGuardSSHNamespace$' -test.timeout=120s
