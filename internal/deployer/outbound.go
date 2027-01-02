package deployer

import (
	"bytes"
	"context"
	"crypto/ecdh"
	_ "embed"
	"encoding/base64"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/NetherQuartz/cu-chi/internal/egress"
)

//go:embed outbound.sh
var outboundApply string

// OutboundPayload is the complete set of entry nodes allowed on a dedicated
// WireGuard exit. No end-user identity or client configuration is needed.
type OutboundPayload struct {
	ServerID, Image, PrivateKey, PublicIP string
	Generation                            int64
	Peers                                 []OutboundPeer
}

type OutboundPeer struct {
	PublicKey, Address string
}

func outboundKey(value string) []byte {
	b, err := base64.StdEncoding.Strict().DecodeString(value)
	if err != nil || len(value) != 44 || len(b) != 32 || [32]byte(b) == [32]byte{} {
		return nil
	}
	return b
}

func (p OutboundPayload) config() ([]byte, error) {
	invalid := errors.New("outbound_configuration_invalid")
	if !idRE.MatchString(p.ServerID) || !ValidImage(p.Image) || p.Generation < 1 || !egress.ValidOutboundIP(p.PublicIP) {
		return nil, invalid
	}
	key, err := ecdh.X25519().NewPrivateKey(outboundKey(p.PrivateKey))
	if err != nil {
		return nil, invalid
	}

	peers := slices.Clone(p.Peers)
	slices.SortFunc(peers, func(a, b OutboundPeer) int { return strings.Compare(a.Address, b.Address) })
	network := netip.MustParsePrefix("172.30.0.0/16")
	seen := map[string]bool{base64.StdEncoding.EncodeToString(key.PublicKey().Bytes()): true}
	var conf bytes.Buffer
	fmt.Fprintf(&conf, "[Interface]\nPrivateKey = %s\nListenPort = 51820\n", p.PrivateKey)
	for i, peer := range peers {
		addr, err := netip.ParsePrefix(peer.Address)
		if err != nil || addr.Bits() != 32 || !network.Contains(addr.Addr()) ||
			peer.Address == "172.30.0.0/32" || peer.Address == "172.30.0.1/32" || peer.Address == "172.30.255.255/32" ||
			i > 0 && peers[i-1].Address == peer.Address || seen[peer.PublicKey] {
			return nil, invalid
		}
		pub, err := ecdh.X25519().NewPublicKey(outboundKey(peer.PublicKey))
		if err != nil {
			return nil, invalid
		}
		// Reject low-order public keys before changing any peers on the exit.
		secret, err := key.ECDH(pub)
		clear(secret)
		if err != nil {
			return nil, invalid
		}
		seen[peer.PublicKey] = true
		fmt.Fprintf(&conf, "\n[Peer]\nPublicKey = %s\nAllowedIPs = %s\n", peer.PublicKey, peer.Address)
	}
	return conf.Bytes(), nil
}

func (SSH) ApplyOutbound(ctx context.Context, c Credentials, p OutboundPayload) error {
	if c.Host != p.PublicIP {
		return errors.New("outbound_ip_mismatch")
	}
	conf, err := p.config()
	if err != nil {
		return err
	}
	defer clear(conf)
	client, err := dial(ctx, c)
	if err != nil {
		return err
	}
	defer client.Close()
	out, err := run(ctx, client, c.User, preflight, nil, nil)
	if err != nil {
		return err
	}
	if !strings.Contains(out, "CUCHI_PREFLIGHT_OK") {
		return errors.New("preflight response missing")
	}
	args := []string{p.ServerID, p.Image, p.PublicIP, strconv.FormatInt(p.Generation, 10), strconv.Itoa(len(conf))}
	out, err = run(ctx, client, c.User, outboundApply, args, conf)
	if err == nil && strings.TrimSpace(out) != "CUCHI_OUTBOUND_OK" {
		return errors.New("outbound acknowledgement missing")
	}
	return err
}
