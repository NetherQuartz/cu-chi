package deployer

import (
	"context"
	_ "embed"
	"errors"
	"strconv"
	"strings"
	"time"
)

//go:embed memory_check.sh
var memoryCheckScript string

type MemoryReport struct {
	Total      int64                      `json:"total_kib"`
	Available  int64                      `json:"available_kib"`
	SwapTotal  int64                      `json:"swap_total_kib"`
	SwapFree   int64                      `json:"swap_free_kib"`
	VM         *MemoryVM                  `json:"vm,omitempty"`
	PSI        *MemoryPSI                 `json:"psi,omitempty"`
	Containers map[string]ContainerMemory `json:"containers"`
	Previous   PreviousBoot               `json:"previous"`
	Kills      []MemoryKill               `json:"kills"`
}

type MemoryVM struct {
	SwapIn  int64 `json:"swap_in"`
	SwapOut int64 `json:"swap_out"`
	OOMKill int64 `json:"oom_kill"`
}
type MemoryPSI struct {
	Some float64 `json:"some"`
	Full float64 `json:"full"`
}
type ContainerMemory struct {
	Current int64 `json:"current"`
	Peak    int64 `json:"peak"`
	OOMKill int64 `json:"oom_kill"`
	Limit   int64 `json:"limit"`
}
type PreviousBoot struct {
	Available bool  `json:"available"`
	KernelOOM int64 `json:"kernel_oom"`
	OOMDKill  int64 `json:"oomd_kill"`
	IOErrors  int64 `json:"io_errors"`
	HungTasks int64 `json:"hung_tasks"`
}
type MemoryKill struct {
	At      time.Time    `json:"at"`
	Source  string       `json:"source"`
	Process string       `json:"process"`
	RSS     int64        `json:"rss_kib"`
	Tasks   *MemoryTasks `json:"tasks,omitempty"`
}

// From the kernel's task table for a single OOM event. Shared pages may
// appear in several processes, so these numbers are not a host total.
type MemoryTasks struct {
	Xray       int64 `json:"xray_kib"`
	Caddy      int64 `json:"caddy_kib"`
	Other      int64 `json:"other_kib"`
	VictimAnon int64 `json:"victim_anon_kib"`
}

func (SSH) CheckMemory(ctx context.Context, c Credentials, id string) (MemoryReport, error) {
	if !idRE.MatchString(id) {
		return MemoryReport{}, errors.New("invalid server identity")
	}
	client, err := dial(ctx, c)
	if err != nil {
		return MemoryReport{}, err
	}
	defer client.Close()
	out, err := run(ctx, client, c.User, memoryCheckScript, []string{id}, nil)
	if err != nil {
		return MemoryReport{}, err
	}
	return parseMemoryReport(out)
}

// Treat the remote response as untrusted. Never pass through journal lines,
// process names outside the fixed list, or intermediate diagnostic output.
func parseMemoryReport(out string) (MemoryReport, error) {
	bad := errors.New("invalid memory report")
	report := MemoryReport{Containers: map[string]ContainerMemory{}, Kills: []MemoryKill{}}
	seen := map[string]bool{}
	var lastKernel *MemoryKill
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		f := strings.Fields(line)
		if len(f) > 0 && f[0] == "TASKS" {
			t := new(MemoryTasks)
			if lastKernel == nil || !memoryNumbers(f[1:], &t.Xray, &t.Caddy, &t.Other, &t.VictimAnon) || t.VictimAnon > lastKernel.RSS {
				return MemoryReport{}, bad
			}
			lastKernel.Tasks = t
			lastKernel = nil
			continue
		}
		lastKernel = nil
		if len(f) == 0 || seen["END"] || (f[0] != "CG" && f[0] != "KILL" && seen[f[0]]) {
			return MemoryReport{}, bad
		}
		seen[f[0]] = true
		switch f[0] {
		case "MEM":
			if !memoryNumbers(f[1:], &report.Total, &report.Available, &report.SwapTotal, &report.SwapFree) || report.Total == 0 || report.Available > report.Total || report.SwapFree > report.SwapTotal {
				return MemoryReport{}, bad
			}
		case "VM":
			v := new(MemoryVM)
			if !memoryNumbers(f[1:], &v.SwapIn, &v.SwapOut, &v.OOMKill) {
				return MemoryReport{}, bad
			}
			report.VM = v
		case "PSI":
			var some, full int64
			if !memoryNumbers(f[1:], &some, &full) || some > 10000 || full > 10000 {
				return MemoryReport{}, bad
			}
			report.PSI = &MemoryPSI{float64(some) / 100, float64(full) / 100}
		case "CG":
			if len(f) != 6 || (f[1] != "xray" && f[1] != "caddy") {
				return MemoryReport{}, bad
			}
			if _, exists := report.Containers[f[1]]; exists {
				return MemoryReport{}, bad
			}
			if f[5] == "max" {
				f[5] = "0"
			}
			var c ContainerMemory
			if !memoryNumbers(f[2:], &c.Current, &c.Peak, &c.OOMKill, &c.Limit) {
				return MemoryReport{}, bad
			}
			report.Containers[f[1]] = c
		case "PREV":
			p := &report.Previous
			var avail int64
			if !memoryNumbers(f[1:], &avail, &p.KernelOOM, &p.OOMDKill, &p.IOErrors, &p.HungTasks) || avail > 1 {
				return MemoryReport{}, bad
			}
			p.Available = avail == 1
		case "KILL":
			if len(f) != 5 || len(report.Kills) >= 12 || (f[2] != "kernel" && f[2] != "oomd") {
				return MemoryReport{}, bad
			}
			switch f[3] {
			case "xray", "caddy", "dockerd", "containerd", "sshd", "apt", "unattended-upgr", "systemd-journal", "other":
			default:
				return MemoryReport{}, bad
			}
			var ts, rss int64
			if !memoryNumbers([]string{f[1], f[4]}, &ts, &rss) || ts <= 0 || ts > 253402300799 {
				return MemoryReport{}, bad
			}
			report.Kills = append(report.Kills, MemoryKill{At: time.Unix(ts, 0).UTC(), Source: f[2], Process: f[3], RSS: rss})
			if f[2] == "kernel" {
				lastKernel = &report.Kills[len(report.Kills)-1]
			}
		case "END":
			if len(f) != 1 {
				return MemoryReport{}, bad
			}
		default:
			return MemoryReport{}, bad
		}
	}
	if !seen["MEM"] || !seen["PREV"] || !seen["END"] {
		return MemoryReport{}, bad
	}
	return report, nil
}

func memoryNumbers(fields []string, values ...*int64) bool {
	if len(fields) != len(values) {
		return false
	}
	for i, s := range fields {
		n, err := strconv.ParseUint(s, 10, 53)
		if err != nil {
			return false
		}
		*values[i] = int64(n)
	}
	return true
}
