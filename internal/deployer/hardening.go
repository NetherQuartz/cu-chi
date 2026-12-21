package deployer

import (
	"context"
	_ "embed"
	"errors"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

//go:embed hardening-firewall.sh
var firewall string

//go:embed hardening.sh
var guardScript string

type GuardPolicy struct {
	ServerID, Operation, PreviousSource    string
	Enabled, RestrictSSH, WasEnabled, Xray bool
	Port, OriginalPort, AWGPort            int
}

var (
	ErrGuardProbe   = errors.New("guard_probe")
	ErrGuardUnknown = errors.New("guard_unknown")
)

func sourceIP(s string) (string, error) {
	ip, err := netip.ParseAddr(s)
	if err != nil || ip.Zone() != "" || !ip.IsGlobalUnicast() {
		return "", errors.New("guard_source")
	}
	return ip.Unmap().String(), nil
}
func (p GuardPolicy) valid(current int) bool {
	if !idRE.MatchString(p.Operation) || !idRE.MatchString(p.ServerID) || p.AWGPort < 0 || p.AWGPort > 65535 || (!p.Xray && p.AWGPort == 0) {
		return false
	}
	for _, port := range []int{p.Port, p.OriginalPort, current} {
		if port < 1 || port > 65535 || port == 443 {
			return false
		}
	}
	if !p.Enabled && (!p.WasEnabled || p.RestrictSSH || p.OriginalPort != p.Port) {
		return false
	}
	if !p.WasEnabled && (p.PreviousSource != "" || p.OriginalPort != current) {
		return false
	}
	if p.PreviousSource != "" {
		ip, err := sourceIP(p.PreviousSource)
		if err != nil || ip != p.PreviousSource {
			return false
		}
	}
	return p.Port >= 1024 || p.Port == current || p.Port == p.OriginalPort
}

// SSH_CONNECTION is supplied by sshd, before sudo filters the environment.
// A translated port at the hosting provider cannot safely be inferred here.
func (p GuardPolicy) peer(client *ssh.Client) (string, error) {
	session, err := client.NewSession()
	if err != nil {
		return "", err
	}
	defer session.Close()
	var out limitedOutput
	session.Stdout = &out
	if err = session.Run(`printf '%s\n' "$SSH_CONNECTION"`); err != nil {
		return "", err
	}
	fields := strings.Fields(out.b.String())
	if len(fields) != 4 || fields[3] != strconv.Itoa(p.OriginalPort) {
		return "", errors.New("guard_drift")
	}
	if !p.RestrictSSH {
		return "any", nil
	}
	return sourceIP(fields[0])
}

func (p GuardPolicy) call(ctx context.Context, client *ssh.Client, user, phase string, args ...string) (string, error) {
	params := append([]string{phase, p.ServerID, p.Operation}, args...)
	return run(ctx, client, user, firewall+"\n"+guardScript, params, nil)
}
func (p GuardPolicy) receipt(out string) (string, error) {
	f := strings.Fields(out)
	if len(f) != 2 || f[0] != "CUCHI_COMMITTED" {
		return "", ErrGuardUnknown
	}
	if p.RestrictSSH {
		return sourceIP(f[1])
	}
	if f[1] != "any" {
		return "", ErrGuardUnknown
	}
	return "", nil
}
func guardFlag(v bool) string {
	if v {
		return "on"
	}
	return "off"
}

// A lost commit reply and a worker restart are both recoverable using the
// operation receipt on the new port. Never replace the host pin.
func (p GuardPolicy) recover(ctx context.Context, c Credentials) (string, error) {
	c.Port = p.Port
	client, err := dial(ctx, c)
	if err != nil {
		return "", err
	}
	defer client.Close()
	stop := context.AfterFunc(ctx, func() { client.Close() })
	defer stop()
	out, err := p.call(ctx, client, c.User, "status")
	if err != nil {
		return "", err
	}
	return p.receipt(out)
}

func (SSH) Harden(ctx context.Context, c Credentials, p GuardPolicy) (string, error) {
	if !p.valid(c.Port) {
		return "", errors.New("guard_invalid")
	}
	old, err := dial(ctx, c)
	if err != nil {
		if !errors.Is(err, ErrHostKey) && c.Port != p.Port {
			if source, check := p.recover(ctx, c); check == nil {
				return source, nil
			}
		}
		return "", err
	}
	defer old.Close()
	stop := context.AfterFunc(ctx, func() { old.Close() })
	defer stop()
	out, err := p.call(ctx, old, c.User, "status")
	if err != nil {
		return "", err
	}
	if strings.HasPrefix(out, "CUCHI_COMMITTED ") {
		return p.receipt(out)
	}
	if strings.TrimSpace(out) != "CUCHI_UNCOMMITTED" {
		return "", ErrGuardUnknown
	}
	peer, err := p.peer(old)
	if err != nil {
		return "", err
	}
	previous := p.PreviousSource
	if previous == "" {
		previous = "any"
	}
	xrayPort := "0"
	if p.Xray {
		xrayPort = "443"
	}
	// Keep the original session open through both independent logins. A
	// separate timer on the VPS handles process death or total network loss.
	committed := false
	defer func() {
		if !committed {
			abort, cancel := context.WithTimeout(context.Background(), 8*time.Second)
			defer cancel()
			closeOnTimeout := context.AfterFunc(abort, func() { old.Close() })
			defer closeOnTimeout()
			_, _ = p.call(abort, old, c.User, "abort")
		}
	}()
	out, err = p.call(ctx, old, c.User, "stage", guardFlag(p.Enabled), strconv.Itoa(p.Port), peer, xrayPort, strconv.Itoa(p.AWGPort), strconv.Itoa(p.OriginalPort), strconv.Itoa(c.Port), previous, guardFlag(p.WasEnabled))
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(out) != "CUCHI_STAGED" {
		return "", ErrGuardUnknown
	}
	// finalize removes the old exception. commit runs over another connection
	// established from scratch under only the final policy.
	op, cancel := context.WithTimeout(ctx, 85*time.Second)
	defer cancel()
	c.Port = p.Port
	for _, phase := range []string{"finalize", "commit"} {
		client, err := dial(op, c)
		if err != nil {
			if errors.Is(err, ErrHostKey) {
				return "", err
			}
			return "", ErrGuardProbe
		}
		stop := context.AfterFunc(op, func() { client.Close() })
		out, err = p.call(op, client, c.User, phase)
		stop()
		client.Close()
		if phase == "finalize" {
			if err != nil || strings.TrimSpace(out) != "CUCHI_FINAL" {
				return "", ErrGuardProbe
			}
			continue
		}
		if err == nil {
			if source, e := p.receipt(out); e == nil {
				committed = true
				return source, nil
			}
		}
		// Serialize against any still-running commit through the same VPS lock.
		if ack, e := p.call(op, old, c.User, "abort"); e == nil {
			if source, e := p.receipt(ack); e == nil {
				committed = true
				return source, nil
			}
			if strings.TrimSpace(ack) == "CUCHI_ABORTED" {
				return "", ErrGuardProbe
			}
		}
		if source, e := p.recover(ctx, c); e == nil {
			committed = true
			return source, nil
		}
	}
	return "", ErrGuardUnknown
}
