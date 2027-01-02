package deployer

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"net"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/NetherQuartz/cu-chi/internal/egress"
	"golang.org/x/crypto/ssh"
)

// RuntimeImage is set to a tested, published digest by GitHub CI.
var RuntimeImage string

//go:embed preflight.sh
var preflight string

//go:embed apply.sh
var apply string
var imageRE = regexp.MustCompile(`^ghcr\.io/netherquartz/cu-chi-awg@sha256:[a-f0-9]{64}$`)
var idRE = regexp.MustCompile(`^[a-f0-9-]{36}$`)

func ValidImage(s string) bool { return imageRE.MatchString(s) }

type Credentials struct {
	Host, User, Fingerprint, AuthMethod string
	Port                                int
	Key, Password                       []byte
}
type Payload struct {
	EgressMode, WarpConfig, WarpAddress string
	OutboundIP                          string
	ServerID, Image                     string
	Port                                int
	Generation                          int64
	Config, WithProbe, Probe            string
	PublicKeys                          []string
	Install                             bool
}
type SSH struct{}

var ErrHostKey = errors.New("SSH host key fingerprint mismatch")
var ErrSSHConnect = errors.New("SSH connection failed")
var ErrSSHHandshake = errors.New("SSH authentication or handshake failed")

func PinnedHostKey(want string) ssh.HostKeyCallback {
	return func(_ string, _ net.Addr, key ssh.PublicKey) error {
		if subtle.ConstantTimeCompare([]byte(ssh.FingerprintSHA256(key)), []byte(want)) != 1 {
			return ErrHostKey
		}
		return nil
	}
}
func dial(ctx context.Context, c Credentials) (*ssh.Client, error) {
	var auth ssh.AuthMethod
	switch c.AuthMethod {
	case "", "key":
		signer, err := ssh.ParsePrivateKey(c.Key)
		if err != nil {
			return nil, errors.New("SSH private key invalid")
		}
		auth = ssh.PublicKeys(signer)
	case "password":
		if len(c.Password) == 0 {
			return nil, errors.New("SSH password missing")
		}
		auth = ssh.Password(string(c.Password))
	default:
		return nil, errors.New("SSH authentication method invalid")
	}
	// Pins identify one public key, not an algorithm. Keep the usual Go
	// negotiation on the first attempt. Only a rejected key permits trying
	// another key type, always with the same pin and before authentication.
	check := PinnedHostKey(c.Fingerprint)
	var algorithms []string
	ctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	for {
		cfg := &ssh.ClientConfig{User: c.User, Auth: []ssh.AuthMethod{auth}, HostKeyAlgorithms: algorithms}
		// x/crypto can invoke this callback again on rekey. Only the initial
		// key exchange can authorize a retry.
		type observation struct {
			kind    string
			matched bool
		}
		var first atomic.Pointer[observation]
		cfg.HostKeyCallback = func(host string, remote net.Addr, key ssh.PublicKey) error {
			err := check(host, remote, key)
			first.CompareAndSwap(nil, &observation{key.Type(), err == nil})
			return err
		}
		client, err := dialSSH(ctx, c, cfg)
		seen := first.Load()
		if err == nil || seen != nil && seen.matched {
			return client, err
		}
		if seen == nil {
			if algorithms != nil {
				// A secondary network or negotiation failure must not mask
				// the mismatch on the original connection.
				return nil, ErrHostKey
			}
			return nil, err
		}
		if ctx.Err() != nil {
			return nil, ErrHostKey
		}
		next := remainingHostKeys(algorithms, seen.kind)
		if len(next) == 0 || algorithms != nil && len(next) == len(algorithms) {
			return nil, ErrHostKey
		}
		algorithms = next
	}
}

func remainingHostKeys(previous []string, rejected string) []string {
	if previous == nil {
		previous = []string{ssh.KeyAlgoED25519, ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384,
			ssh.KeyAlgoECDSA521, ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256}
	}
	return slices.DeleteFunc(slices.Clone(previous), func(algo string) bool {
		// Both RSA signature algorithms use a single ssh-rsa public key.
		return algo == rejected || rejected == ssh.KeyAlgoRSA && (algo == ssh.KeyAlgoRSASHA512 || algo == ssh.KeyAlgoRSASHA256)
	})
}

func dialSSH(ctx context.Context, c Credentials, cfg *ssh.ClientConfig) (*ssh.Client, error) {
	d := net.Dialer{Timeout: 10 * time.Second}
	addr := net.JoinHostPort(c.Host, strconv.Itoa(c.Port))
	raw, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, ErrSSHConnect
	}
	raw.SetDeadline(time.Now().Add(15 * time.Second))
	stop := context.AfterFunc(ctx, func() { raw.Close() })
	defer stop()
	conn, chans, reqs, err := ssh.NewClientConn(raw, addr, cfg)
	if err != nil {
		raw.Close()
		if errors.Is(err, ErrHostKey) {
			return nil, ErrHostKey
		}
		return nil, ErrSSHHandshake
	}
	raw.SetDeadline(time.Time{})
	return ssh.NewClient(conn, chans, reqs), nil
}
func quote(s string) string { return "'" + strings.ReplaceAll(s, "'", "'\"'\"'") + "'" }

type limitedOutput struct {
	b     bytes.Buffer
	limit int
}

func (w *limitedOutput) Write(p []byte) (int, error) {
	n := len(p)
	if w.limit == 0 {
		w.limit = 16 << 10
	}
	if w.b.Len() < w.limit {
		remaining := w.limit - w.b.Len()
		if len(p) > remaining {
			p = p[:remaining]
		}
		w.b.Write(p)
	}
	return n, nil
}

var ErrDockerUnavailable = errors.New("docker_unavailable")
var ErrMemoryPressure = errors.New("memory_pressure")

func run(ctx context.Context, c *ssh.Client, user, script string, args []string, input []byte) (string, error) {
	return runWithOutputLimit(ctx, c, user, script, args, input, 0)
}

func runWithOutputLimit(ctx context.Context, c *ssh.Client, user, script string, args []string, input []byte, limit int) (string, error) {
	// Opening a session also waits for a reply from the SSH server.
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	session, err := c.NewSession()
	if err != nil {
		return "", errors.New("SSH session failed")
	}
	defer session.Close()
	prefix := ""
	if user != "root" {
		prefix = "sudo -n "
	}
	cmd := prefix + "/bin/bash -c " + quote(script) + " --"
	for _, a := range args {
		cmd += " " + quote(a)
	}
	session.Stdin = bytes.NewReader(input)
	out := limitedOutput{limit: limit}
	session.Stdout = &out
	session.Stderr = io.Discard
	err = session.Run(cmd)
	if err != nil {
		if strings.Contains(out.b.String(), "CUCHI_ERROR_memory_pressure") {
			return "", ErrMemoryPressure
		}
		if strings.Contains(out.b.String(), "CUCHI_ERROR_docker_unavailable") {
			return "", ErrDockerUnavailable
		}
		if strings.Contains(out.b.String(), "CUCHI_ERROR_xhttp_busy") {
			return "", errors.New("xhttp_busy")
		}
		for _, code := range []string{"xhttp_rollback_failed", "xhttp_tls_failed", "xhttp_proxy_failed", "xhttp_port_busy", "xhttp_site_failed", "xhttp_runtime_failed", "guard_prerequisites", "guard_owner", "guard_busy", "guard_drift", "guard_conflict", "guard_port", "guard_rules", "guard_expired", "egress_rollback_failed", "xray_probe_failed", "outbound_ip_mismatch", "outbound_egress_failed", "outbound_configuration_invalid", "warp_registration_failed", "warp_configuration_invalid", "warp_egress_failed", "root_required", "ubuntu_lts_required", "amd64_required", "tun_unavailable", "active_ufw", "foreign_container", "foreign_network", "stale_generation", "runtime_start_failed", "gateway_lan_ip_missing", "wireguard_module_missing", "gateway_dedicated_vm_required", "gateway_egress_failed", "gateway_dns_failed", "gateway_https_failed"} {
			if strings.Contains(out.b.String(), "CUCHI_ERROR_"+code) {
				return "", errors.New(code)
			}
		}
		if ctx.Err() != nil {
			return "", errors.New("SSH operation timed out or cancelled")
		}
		return "", errors.New("remote command failed; check VPS disk, Docker, network and provider firewall")
	}
	return out.b.String(), nil
}
func (SSH) Check(ctx context.Context, c Credentials) error {
	client, err := dial(ctx, c)
	if err != nil {
		return err
	}
	defer client.Close()
	out, err := run(ctx, client, c.User, preflight, nil, nil)
	if err == nil && !strings.Contains(out, "CUCHI_PREFLIGHT_OK") {
		return errors.New("preflight response missing")
	}
	return err
}
func (SSH) Apply(ctx context.Context, c Credentials, p Payload) error {
	if p.EgressMode == "" {
		p.EgressMode = "direct"
	}
	modeFile := p.EgressMode
	switch p.EgressMode {
	case "outbound":
		cfg := egress.Config{WireGuard: p.WarpConfig, Address: p.WarpAddress, OutboundIP: p.OutboundIP}
		if _, _, _, err := cfg.WireGuardPeer(); err != nil || p.OutboundIP == "" || p.OutboundIP == c.Host {
			return errors.New("outbound_configuration_invalid")
		}
		// Commit the key and its /32 together by replacing a single pointer.
		// A later change of exit must never overwrite rollback material.
		modeFile = fmt.Sprintf("outbound-%x", sha256.Sum256([]byte(cfg.WireGuard+cfg.Address)))
	case "warp":
		cfg := egress.Config{WireGuard: p.WarpConfig, Address: p.WarpAddress}
		if _, _, _, err := cfg.WireGuardPeer(); err != nil || p.OutboundIP != "" {
			return errors.New("warp_configuration_invalid")
		}
	case "direct":
		if p.OutboundIP != "" || p.WarpConfig != "" || p.WarpAddress != "" {
			return errors.New("invalid egress mode")
		}
	default:
		return errors.New("invalid egress mode")
	}
	if !idRE.MatchString(p.ServerID) || !ValidImage(p.Image) || p.Port < 1 || p.Port > 65535 || p.Generation < 1 {
		return errors.New("invalid deployment configuration")
	}
	client, err := dial(ctx, c)
	if err != nil {
		return err
	}
	defer client.Close()
	pre, err := run(ctx, client, c.User, preflight, nil, nil)
	if err != nil {
		return err
	}
	if !strings.Contains(pre, "CUCHI_PREFLIGHT_OK") {
		return errors.New("preflight response missing")
	}
	var b bytes.Buffer
	tw := tar.NewWriter(&b)
	for _, f := range []struct{ name, data string }{{"egress-mode", modeFile + "\n"}, {"warp.conf", p.WarpConfig}, {"warp-address", p.WarpAddress + "\n"}, {"awg0.conf", p.Config}, {"with-probe.conf", p.WithProbe}, {"probe.conf", p.Probe}, {"peers", strings.Join(p.PublicKeys, "\n") + trailing(p.PublicKeys)}} {
		if err = tw.WriteHeader(&tar.Header{Name: f.name, Mode: 0600, Size: int64(len(f.data))}); err != nil {
			return err
		}
		if _, err = tw.Write([]byte(f.data)); err != nil {
			return err
		}
	}
	if err = tw.Close(); err != nil {
		return err
	}
	mode := "sync"
	if p.Install {
		mode = "deploy"
	}
	out, err := run(ctx, client, c.User, apply, []string{p.ServerID, p.Image, strconv.Itoa(p.Port), fmt.Sprint(p.Generation), mode, p.OutboundIP}, b.Bytes())
	if err == nil && !strings.Contains(out, "CUCHI_APPLY_OK") {
		return errors.New("deployment acknowledgement missing")
	}
	return err
}
func trailing(v []string) string {
	if len(v) > 0 {
		return "\n"
	}
	return ""
}

// DiscoverHostFingerprint observes the first host key without sending credentials.
// The caller must persist it before any authenticated connection (TOFU).
func DiscoverHostFingerprint(ctx context.Context, host string, port int) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	raw, err := (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		return "", errors.New("SSH host discovery connection failed")
	}
	defer raw.Close()
	raw.SetDeadline(time.Now().Add(15 * time.Second))
	stop := context.AfterFunc(ctx, func() { raw.Close() })
	defer stop()
	observed := errors.New("SSH host key observed")
	var fingerprint string
	cfg := &ssh.ClientConfig{User: "cuchi-host-check", HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
		fingerprint = ssh.FingerprintSHA256(key)
		return observed
	}}
	_, _, _, err = ssh.NewClientConn(raw, net.JoinHostPort(host, strconv.Itoa(port)), cfg)
	if !errors.Is(err, observed) || fingerprint == "" {
		return "", errors.New("SSH host discovery handshake failed")
	}
	return fingerprint, nil
}
