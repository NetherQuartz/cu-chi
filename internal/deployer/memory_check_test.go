package deployer

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestMemoryCheckScript(t *testing.T) {
	raw, err := os.ReadFile("memory_check.sh")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	put := func(path, contents string) {
		t.Helper()
		path = filepath.Join(dir, path)
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
			t.Fatal(err)
		}
	}
	put("proc/meminfo", "MemTotal: 2048 kB\nMemAvailable: 777 kB\nSwapTotal: 0 kB\nSwapFree: 0 kB\n")
	put("proc/vmstat", "pswpin 13\npswpout 34\noom_kill 0\n")
	put("proc/pressure/memory", "some avg10=5.12 avg60=2.00\nfull avg10=0.01 avg60=0.00\n")
	x, c := strings.Repeat("a", 64), strings.Repeat("b", 64)
	for _, path := range []string{"sys/fs/cgroup/system.slice/docker-" + x + ".scope/", "sys/fs/cgroup/docker/" + c + "/"} {
		put(path+"memory.current", "1024\n")
		put(path+"memory.events", "oom 7\noom_kill 3\n")
		put(path+"memory.max", "max\n")
	}
	put("sys/fs/cgroup/docker/"+c+"/memory.peak", "4096\n")
	put("sys/fs/cgroup/docker/"+c+"/memory.max", "32768\n")

	const mocks = `getconf(){ echo 4096; }
timeout() {
  [[ $1 == -k && $2 == 1 && $3 -le 7 ]] || return 1
  shift 3
  "$@"
}
docker(){
  [[ $1 == inspect && $3 == *io.cuchi.xhttp* ]] || return 1
  if [[ $4 == cuchi-site ]]; then echo "$cid $owner"
  elif [[ $mode == foreign ]]; then echo "$xid FOREIGN"
  else echo "$xid $owner"; fi
}
journalctl(){
  [[ "$*" == *--boot=-1* && "$*" == *"_TRANSPORT=kernel + _SYSTEMD_UNIT=systemd-oomd.service"* ]] || return 1
  cat fixture.log
  [[ $mode != timeout ]]
}
`
	script := mocks + strings.NewReplacer("/proc/", "proc/", "/sys/", "sys/").Replace(string(raw))
	const sample = "MEM 2048 777 0 0\nVM 13 34 0\nPSI 512 1\n"
	const cgX = "CG xray 1024 0 3 max\n"
	const cgC = "CG caddy 1024 4096 3 32768\n"
	const logs = `1765751234.123456 kernel: private field ignored
1765751235.123456 kernel: blk_update_request: I/O error, dev vda, sector 123
1765751236.123456 kernel: INFO: task dockerd:1234 blocked for more than 120 seconds.
1765751237.123456 kernel: Out of memory: Killed process 1234 (xray) total-vm:8000kB, anon-rss:1024kB, file-rss:16kB, shmem-rss:2kB, UID:65532
1765751238.001234 kernel: Memory cgroup out of memory: Killed process 1000 (private app) total-vm:5000kB, anon-rss:123kB
1765751239.000000 systemd-oomd[37]: Killed /system.slice/docker-%s.scope due to memory pressure.
`
	oom := fmt.Sprintf(logs, c)
	const table = `1765751232.111111 kernel: Tasks state (memory values in pages):
1765751232.111112 kernel: [  pid  ]   uid  tgid total_vm      rss rss_anon rss_file rss_shmem pgtables_bytes swapents oom_score_adj name
1765751232.111113 kernel: [    150] 65532 150  9000    111 100 11 0 65536 0 -500 xray
1765751232.111114 kernel: [   1234] 65532 1234 8000    260 256 4 0 65536 0 0 caddy
1765751232.111115 kernel: [    377]     0 377  8025    100 80 20 0 65536 0 0 private app
1765751232.111116 kernel: [1030405]     0 1030405 8025  15 13 2 0 65536 0 0 xray
1765751232.111117 kernel: oom-kill:constraint=CONSTRAINT_NONE,task=caddy,pid=1234,uid=65532
`
	const killed = "1765751232.111118 kernel: Out of memory: Killed process 1234 (caddy) total-vm:8000kB, anon-rss:1024kB, file-rss:16kB, shmem-rss:0kB, UID:65532\n"
	const killReport = cgX + cgC + "PREV 1 1 0 0 0\nKILL 1765751232 kernel caddy 1040\n"
	var systemLog, systemWant string
	for i, name := range []string{"sshd-session", "apt-get", "unattended-upgr", "systemd-journal", "containerd", "sshd", "apt", "caddy"} {
		systemLog += fmt.Sprintf("%d.202600 kernel[0]: Out of memory: Killed process 1234 (%s) total-vm:8000kB, anon-rss:1kB, file-rss:0kB, shmem-rss:0kB, UID:0\n", i+1, name)
		name = strings.TrimSuffix(strings.TrimSuffix(name, "-session"), "-get")
		systemWant += fmt.Sprintf("KILL %d kernel %s 1\n", i+1, name)
	}
	var repeated, last string
	for i := 1; i <= 15; i++ {
		repeated += fmt.Sprintf("%d.123456 kernel: Out of memory: Killed process 31 (dockerd) anon-rss:123kB\n", i)
		if i >= 4 {
			last += fmt.Sprintf("KILL %d kernel dockerd 123\n", i)
		}
	}
	for _, tt := range []struct{ mode, journal, want string }{
		{"tasks", table + killed, killReport + "TASKS 504 1040 400 1024\n"},
		{"malformed", strings.Replace(table, "111 100", "bad 100", 1) + killed, killReport},
		{"missing-victim", strings.Replace(table, "[   1234]", "[   9999]", 1) + killed, killReport},
		{"stale", strings.Replace(table, "1765751232.", "1765751032.", 1) + killed, killReport},
		{"reset", table + killed + killed, cgX + cgC + "PREV 1 2 0 0 0\nKILL 1765751232 kernel caddy 1040\nTASKS 504 1040 400 1024\nKILL 1765751232 kernel caddy 1040\n"},
		{"working", oom, cgX + cgC + "PREV 1 2 1 1 1\nKILL 1765751237 kernel xray 1042\nKILL 1765751238 kernel other 123\nKILL 1765751239 oomd caddy 0\n"},
		{"foreign", "10.000000 kernel: ready\n11.000000 systemd-oomd[41]: Killed /system.slice/docker-" + x + ".scope due to memory pressure.\n", cgC + "PREV 1 0 1 0 0\nKILL 11 oomd other 0\n"},
		{"empty", "", cgX + cgC + "PREV 0 0 0 0 0\n"},
		{"system", systemLog, cgX + cgC + "PREV 1 8 0 0 0\n" + systemWant},
		{"timeout", oom, cgX + cgC + "PREV 0 0 0 0 0\n"},
		{"healthy", "10.000000 kernel: normal boot\n", cgX + cgC + "PREV 1 0 0 0 0\n"},
		{"bounded", repeated, cgX + cgC + "PREV 1 15 0 0 0\n" + last},
	} {
		t.Run(tt.mode, func(t *testing.T) {
			put("fixture.log", tt.journal)
			cmd := exec.Command("bash", "-c", script, "--", "00000000-0000-0000-0000-000000000001")
			cmd.Dir = dir
			cmd.Env = append(os.Environ(), "xid="+x, "cid="+c, "mode="+tt.mode)
			out, err := cmd.CombinedOutput()
			if err != nil || string(out) != sample+tt.want+"END\n" {
				t.Fatalf("unexpected report: %v %q", err, out)
			}
		})
	}
}
