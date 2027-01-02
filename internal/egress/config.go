// Package egress validates restricted WireGuard profiles for WARP and managed exits.
// It never passes wg-quick hooks, routing directives or untrusted shell text through.
package egress

import (
	"bufio"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

var ErrConfig = errors.New("invalid WARP configuration")

type Config struct {
	WireGuard string
	Address   string
	// OutboundIP is set only for a managed exit. Both the peer endpoint and
	// the observed public IPv4 must agree with this inventory address.
	OutboundIP string
}

func Parse(raw string) (Config, error) {
	return parse(raw, make(map[string]map[string]string), "")
}

func ValidOutboundIP(raw string) bool {
	ip, err := netip.ParseAddr(raw)
	return err == nil && ip.Is4() && ip.IsGlobalUnicast() && !ip.IsPrivate() &&
		!netip.MustParsePrefix("100.64.0.0/10").Contains(ip) && ip.As4()[0] != 0 && ip.As4()[0] < 240
}

// NewOutbound never accepts user-authored WG text. The registration parser
// above cannot opt a Cloudflare profile into this separately validated mode.
func NewOutbound(privateKey, publicKey, ip, address string) (Config, error) {
	if !ValidOutboundIP(ip) {
		return Config{}, ErrConfig
	}
	if !strings.Contains(address, "/") {
		address += "/32"
	}
	cfg := Config{WireGuard: peerConfig(privateKey, publicKey, ip+":51820"), Address: address, OutboundIP: ip}
	if _, _, _, err := cfg.WireGuardPeer(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// WireGuardPeer returns validated fields for a userspace implementation.
// The normalized wg setconf format stores the tunnel address separately.
func (c Config) WireGuardPeer() (privateKey, publicKey, endpoint string, err error) {
	if len(c.WireGuard)+len(c.Address) > 8192 {
		return "", "", "", ErrConfig
	}
	fields := make(map[string]map[string]string)
	raw := strings.Replace(c.WireGuard, "[Interface]\n", "[Interface]\nAddress = "+c.Address+"\n", 1)
	if checked, err := parse(raw, fields, c.OutboundIP); err != nil || checked != c {
		return "", "", "", ErrConfig
	}
	return fields["Interface"]["PrivateKey"], fields["Peer"]["PublicKey"], fields["Peer"]["Endpoint"], nil
}

func parse(raw string, fields map[string]map[string]string, outboundIP string) (Config, error) {
	if len(raw) > 8192 {
		return Config{}, ErrConfig
	}
	fields["Interface"], fields["Peer"] = map[string]string{}, map[string]string{}
	seen := map[string]bool{}
	section := ""
	scan := bufio.NewScanner(strings.NewReader(raw))
	for scan.Scan() {
		line := strings.TrimSpace(scan.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "[") {
			section = strings.Trim(line, "[]")
			if fields[section] == nil || seen[section] || line != "["+section+"]" || section == "Peer" && !seen["Interface"] {
				return Config{}, ErrConfig
			}
			seen[section] = true
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		if !ok || section == "" || v == "" || strings.ContainsAny(v, "\x00\r") {
			return Config{}, ErrConfig
		}
		if _, ok = fields[section][k]; ok {
			return Config{}, ErrConfig
		}
		fields[section][k] = v
	}
	if scan.Err() != nil || !seen["Interface"] || !seen["Peer"] {
		return Config{}, ErrConfig
	}
	iface, peer := fields["Interface"], fields["Peer"]
	for k := range iface {
		if k != "PrivateKey" && k != "Address" && k != "DNS" && k != "MTU" {
			return Config{}, ErrConfig
		}
	}
	for k := range peer {
		if k != "PublicKey" && k != "AllowedIPs" && k != "Endpoint" && k != "PersistentKeepalive" {
			return Config{}, ErrConfig
		}
	}
	for _, key := range []string{iface["PrivateKey"], peer["PublicKey"]} {
		b, e := base64.StdEncoding.DecodeString(key)
		if e != nil || len(b) != 32 || base64.StdEncoding.EncodeToString(b) != key || [32]byte(b) == [32]byte{} {
			return Config{}, ErrConfig
		}
	}
	address := ""
	for _, v := range strings.Split(iface["Address"], ",") {
		p, e := netip.ParsePrefix(strings.TrimSpace(v))
		if e != nil {
			return Config{}, ErrConfig
		}
		if p.Addr().Is4() {
			space := netip.MustParsePrefix("172.16.0.0/12")
			if outboundIP != "" {
				space = netip.MustParsePrefix("172.30.0.0/16")
				switch p.Addr().String() {
				case "172.30.0.0", "172.30.0.1", "172.30.255.255":
					return Config{}, ErrConfig
				}
			}
			if address != "" || p.Bits() != 32 || !space.Contains(p.Addr()) {
				return Config{}, ErrConfig
			}
			address = p.String()
		} else if p.Bits() != 128 {
			return Config{}, ErrConfig
		}
	}
	if address == "" {
		return Config{}, ErrConfig
	}
	host, port, e := net.SplitHostPort(peer["Endpoint"])
	n, pe := strconv.Atoi(port)
	if e != nil || pe != nil || n < 1 || n > 65535 {
		return Config{}, ErrConfig
	}
	// wgcf currently exports this hostname or an IP in Cloudflare's WARP ranges.
	allowed := host == "engage.cloudflareclient.com"
	if ip, e := netip.ParseAddr(host); e == nil {
		allowed = netip.MustParsePrefix("162.159.192.0/24").Contains(ip) || netip.MustParsePrefix("162.159.193.0/24").Contains(ip)
	}
	if outboundIP != "" {
		allowed = ValidOutboundIP(outboundIP) && peer["Endpoint"] == outboundIP+":51820"
	}
	if !allowed {
		return Config{}, ErrConfig
	}
	if peer["AllowedIPs"] != "0.0.0.0/0, ::/0" && peer["AllowedIPs"] != "0.0.0.0/0" {
		return Config{}, ErrConfig
	}
	// IPv6 stays blocked, consistent with existing profiles; DNS stays inside AWG.
	return Config{WireGuard: peerConfig(iface["PrivateKey"], peer["PublicKey"], peer["Endpoint"]), Address: address, OutboundIP: outboundIP}, nil
}

func peerConfig(private, public, endpoint string) string {
	return fmt.Sprintf("[Interface]\nPrivateKey = %s\n[Peer]\nPublicKey = %s\nEndpoint = %s\nAllowedIPs = 0.0.0.0/0\nPersistentKeepalive = 25\n", private, public, endpoint)
}
