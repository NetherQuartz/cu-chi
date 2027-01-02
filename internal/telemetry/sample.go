package telemetry

import "time"

// Samples contain counters and public peer identities only, never configuration or keys.
type Peer struct {
	Key               string
	RX, TX, Handshake int64
}

// Xray labels are scoped to one server. Neither labels nor per-device
// counters belong in host history or the monitoring API.
type XrayTraffic struct{ Up, Down int64 }
type XrayStats struct {
	Epoch string
	Users map[string]XrayTraffic
}

type Sample struct {
	At           time.Time `json:"at"`
	Boot         string    `json:"boot"`
	Epoch        string    `json:"epoch"`
	Interface    string    `json:"interface"`
	CPU, Idle    int64
	Cores        int           `json:"cores"`
	MemoryTotal  int64         `json:"memory_total"`
	MemoryUsed   int64         `json:"memory_used"`
	XrayRSS      int64         `json:"xray_rss,omitempty"`
	CaddyRSS     int64         `json:"caddy_rss,omitempty"`
	DiskTotal    int64         `json:"disk_total"`
	DiskUsed     int64         `json:"disk_used"`
	RX           int64         `json:"rx"`
	TX           int64         `json:"tx"`
	Uptime       float64       `json:"uptime"`
	Tunnel       bool          `json:"tunnel"`
	Xray         *bool         `json:"xray,omitempty"`
	Site         *bool         `json:"site,omitempty"`
	Reachability *Reachability `json:"reachability,omitempty"`
	Peers        []Peer        `json:"-"`
	XrayStats    *XrayStats    `json:"-"`

	// Listener observed inside the owned exit container. No check on ingress hosts.
	OutboundListener *bool `json:"outbound_listener,omitempty"`
}
type Point struct {
	Sample
	Issue       string   `json:"issue,omitempty"`
	Missing     bool     `json:"missing,omitempty"`
	CPUPercent  *float64 `json:"cpu_percent"`
	ReceiveRate *float64 `json:"receive_rate"`
	SendRate    *float64 `json:"send_rate"`
}

func Between(s Sample, old *Sample) Point {
	p := Point{Sample: s}
	p.Peers = nil
	p.XrayStats = nil
	if old == nil || old.Boot != s.Boot {
		return p
	}
	dt := s.At.Sub(old.At).Seconds()
	if dt < 1 || dt > 180 {
		return p
	}
	if s.CPU > old.CPU && s.Idle >= old.Idle && s.Idle-old.Idle <= s.CPU-old.CPU {
		v := 100 * (1 - float64(s.Idle-old.Idle)/float64(s.CPU-old.CPU))
		p.CPUPercent = &v
	}
	if old.Interface == s.Interface && s.RX >= old.RX && s.TX >= old.TX {
		rx := float64(s.RX-old.RX) / dt
		tx := float64(s.TX-old.TX) / dt
		p.ReceiveRate = &rx
		p.SendRate = &tx
	}
	return p
}

// A reset starts a fresh baseline: never turn an unknown interval into a spike.
func Delta(rx, tx, oldRX, oldTX int64, sameEpoch bool) (int64, int64, bool) {
	if !sameEpoch || rx < oldRX || tx < oldTX {
		return 0, 0, true
	}
	return rx - oldRX, tx - oldTX, false
}
