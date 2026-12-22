package deployer

import (
	"strings"
	"testing"
)

func TestMemoryReport(t *testing.T) {
	const base = "MEM 2048 1500 4096 300\nPREV 1 1 0 0 1\n"
	const event = "KILL 1700000000 kernel xray 1300\n"
	const extra = "VM 20 50 0\nPSI 800 125\nCG xray 300 700 1 max\nCG caddy 128 256 0 1024\n"
	r, err := parseMemoryReport(base + extra + event + "END\n")
	if err != nil || r.Total != 2048 || r.SwapFree != 300 || r.VM.SwapOut != 50 || r.PSI.Full != 1.25 || r.Containers["xray"].Limit != 0 || r.Containers["caddy"].Limit != 1024 || r.Previous.KernelOOM != 1 || r.Previous.HungTasks != 1 || len(r.Kills) != 1 || r.Kills[0].At.Unix() != 1700000000 || r.Kills[0].RSS != 1300 {
		t.Fatalf("report: %+v %v", r, err)
	}
	if r, err := parseMemoryReport("MEM 2048 1521 0 0\nPREV 0 0 0 0 0\nEND"); err != nil || r.Previous.Available || r.VM != nil || r.PSI != nil || len(r.Containers) != 0 {
		t.Fatal("missing journal or metrics", err)
	}
	for _, bad := range []string{"", "PREV 1 0 0 0 0\nEND", base, base + base + "END", base + extra + extra + "END", base + "CG other 20 40 0 max\nEND", base + "PSI 10001 20\nEND", base + strings.Repeat(event, 13) + "END", base + "KILL 1700000000 kernel private 200\nEND", base + "KILL 1700000000 private xray 42\nEND", base + "KILL 340000000000 kernel xray 42\nEND", base + "VM -1 0 0\nEND", base + "END\nsecret", base + "CG xray 129 136 0 34873198743349876121\nEND"} {
		if _, err := parseMemoryReport(bad); err == nil {
			t.Error("accepted invalid report")
		}
	}
}

func TestMemoryTasks(t *testing.T) {
	const header = "MEM 2048 1500 4096 300\nPREV 1 2 0 0 1\n"
	const kernel = "KILL 1700000000 kernel xray 1300\n"
	const tasks = "TASKS 1300 120 1020 1200\n"
	r, err := parseMemoryReport(header + kernel + tasks + kernel + tasks + "END")
	if err != nil || len(r.Kills) != 2 || r.Kills[1].Tasks == nil || *r.Kills[1].Tasks != (MemoryTasks{1300, 120, 1020, 1200}) {
		t.Fatal("missing OOM snapshot", err)
	}
	for _, invalid := range []string{
		tasks, kernel + tasks + tasks, kernel + "TASKS 10 5 4 2000\n", kernel + "TASKS 10 private 15 0\n",
		"KILL 1700000000 oomd other 0\n" + tasks, kernel + "VM 0 0 0\n" + tasks,
	} {
		if _, err := parseMemoryReport(header + invalid + "END"); err == nil {
			t.Error("accepted invalid OOM snapshot")
		}
	}
}
