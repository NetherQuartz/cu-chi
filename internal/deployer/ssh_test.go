package deployer

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"net"
	"os/exec"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func TestPinnedSSHHandshakeRejectsChangedHost(t *testing.T) {
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	signer, _ := ssh.NewSignerFromKey(key)
	block, _ := ssh.MarshalPrivateKey(key, "ephemeral test")
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 2; i++ {
			raw, err := listener.Accept()
			if err != nil {
				return
			}
			cfg := &ssh.ServerConfig{PublicKeyCallback: func(ssh.ConnMetadata, ssh.PublicKey) (*ssh.Permissions, error) { return nil, nil }}
			cfg.AddHostKey(signer)
			server, _, _, err := ssh.NewServerConn(raw, cfg)
			if err == nil {
				server.Close()
			}
			raw.Close()
		}
	}()
	c := Credentials{Host: "127.0.0.1", Port: listener.Addr().(*net.TCPAddr).Port, User: "root", Key: pem.EncodeToMemory(block), Fingerprint: ssh.FingerprintSHA256(signer.PublicKey())}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	client, err := dial(ctx, c)
	if err != nil {
		t.Fatal(err)
	}
	client.Close()
	c.Fingerprint = "SHA256:wrong"
	if _, err = dial(ctx, c); !errors.Is(err, ErrHostKey) {
		t.Fatalf("changed host accepted: %v", err)
	}
	<-done
}
func TestShellQuotingAndRuntimePin(t *testing.T) {
	value := "$(exit 9) `exit 8` '\n; exit 7"
	result, err := exec.Command("/bin/sh", "-c", "printf %s "+quote(value)).Output()
	if err != nil || string(result) != value {
		t.Fatal("shell argument escaped its boundary")
	}
	digest := "ghcr.io/netherquartz/cu-chi-awg@sha256:" + strings.Repeat("a", 64)
	if !ValidImage(digest) {
		t.Fatal("valid digest rejected")
	}
	for _, bad := range []string{"ghcr.io/netherquartz/cu-chi-awg:main", digest + "; id", "docker.io/other@sha256:" + strings.Repeat("a", 64)} {
		if ValidImage(bad) {
			t.Fatal("unpinned/foreign image accepted")
		}
	}
}
func TestSSHHandshakeCancellation(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		raw, err := listener.Accept()
		if err != nil {
			return
		}
		defer raw.Close()
		<-stop
	}()
	defer func() { close(stop); listener.Close(); <-done }()
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	block, _ := ssh.MarshalPrivateKey(key, "")
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err = dial(ctx, Credentials{Host: "127.0.0.1", Port: listener.Addr().(*net.TCPAddr).Port, User: "root", Key: pem.EncodeToMemory(block)})
	if err == nil || time.Since(start) > time.Second {
		t.Fatal("handshake did not respect context")
	}
}

// Simulate a host that authenticates but never answers the channel open.
type stalledConn struct {
	ssh.Conn
	closed chan struct{}
}

func (c *stalledConn) OpenChannel(string, []byte) (ssh.Channel, <-chan *ssh.Request, error) {
	select {
	case <-c.closed:
	case <-time.After(2 * time.Second):
	}
	return nil, nil, errors.New("closed")
}

func (c *stalledConn) Close() error {
	close(c.closed)
	return nil
}

func TestSSHSessionOpenCancellation(t *testing.T) {
	c := &stalledConn{closed: make(chan struct{})}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	err := checkXHTTPHost(ctx, &ssh.Client{Conn: c}, "root")
	if err == nil || ctx.Err() != context.DeadlineExceeded || time.Since(start) > time.Second {
		t.Fatalf("channel open did not respect context: %v", err)
	}
}

func TestSSHPasswordAndHostPin(t *testing.T) {
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	signer, _ := ssh.NewSignerFromKey(key)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	attempts := make(chan string, 3)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for n := 0; n < 3; n++ {
			raw, err := listener.Accept()
			if err != nil {
				return
			}
			raw.SetDeadline(time.Now().Add(5 * time.Second))
			cfg := &ssh.ServerConfig{PasswordCallback: func(meta ssh.ConnMetadata, password []byte) (*ssh.Permissions, error) {
				attempts <- string(password)
				if meta.User() == "root" && string(password) == " test password \n" {
					return nil, nil
				}
				return nil, errors.New("denied")
			}}
			cfg.AddHostKey(signer)
			conn, _, _, err := ssh.NewServerConn(raw, cfg)
			if err == nil {
				conn.Close()
			}
			raw.Close()
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c := Credentials{Host: "127.0.0.1", Port: listener.Addr().(*net.TCPAddr).Port, User: "root", AuthMethod: "password", Password: []byte(" test password \n"), Fingerprint: ssh.FingerprintSHA256(signer.PublicKey())}
	client, err := dial(ctx, c)
	if err != nil {
		t.Fatal(err)
	}
	client.Close()
	c.Password = []byte("wrong")
	if _, err = dial(ctx, c); err == nil || strings.Contains(err.Error(), "wrong") {
		t.Fatal("wrong password accepted or exposed")
	}
	c.Fingerprint = "SHA256:wrong"
	if _, err = dial(ctx, c); !errors.Is(err, ErrHostKey) {
		t.Fatal("changed host accepted")
	}
	<-done
	close(attempts)
	var got []string
	for p := range attempts {
		got = append(got, p)
	}
	if len(got) != 2 || got[0] != " test password \n" || got[1] != "wrong" {
		t.Fatal("password sent before host verification, or changed")
	}
}
