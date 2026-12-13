//go:build linux

package main

import (
	"crypto/tls"
	"crypto/x509"
	"net"
	"testing"
	"time"
)

// tcpPair returns the two ends of a loopback TCP connection.
func tcpPair(t *testing.T) (client, server net.Conn) {
	t.Helper()
	lc := &net.ListenConfig{}
	ln, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			close(accepted)
			return
		}
		accepted <- c
	}()
	d := &net.Dialer{Timeout: time.Second}
	client, err = d.DialContext(t.Context(), "tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	server, ok := <-accepted
	if !ok {
		t.Fatal("accept failed")
	}
	t.Cleanup(func() {
		_ = client.Close()
		_ = server.Close()
	})
	return client, server
}

// waitPeek polls peek until it returns want or a second passes.
func waitPeek(t *testing.T, c net.Conn, want peekState) {
	t.Helper()
	deadline := time.Now().Add(time.Second)
	for {
		got := peek(c)
		if got == want {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("peek = %v, want %v", got, want)
		}
		time.Sleep(time.Millisecond)
	}
}

func TestPeek_NonSocketIsUnknown(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	if got := peek(a); got != peekUnknown {
		t.Errorf("peek(net.Pipe) = %v, want peekUnknown", got)
	}
}

func TestPeek_OpenIdleConnectionIsEmpty(t *testing.T) {
	client, _ := tcpPair(t)
	if got := peek(client); got != peekEmpty {
		t.Errorf("peek(idle) = %v, want peekEmpty", got)
	}
}

func TestPeek_PendingDataIsPendingAndNotConsumed(t *testing.T) {
	client, server := tcpPair(t)
	if _, err := server.Write([]byte("x")); err != nil {
		t.Fatalf("write: %v", err)
	}
	waitPeek(t, client, peekPending)
	// MSG_PEEK must leave the byte in the socket.
	_ = client.SetReadDeadline(time.Now().Add(time.Second))
	var b [1]byte
	if n, err := client.Read(b[:]); err != nil || n != 1 || b[0] != 'x' {
		t.Fatalf("read after peek = %d %q %v, want the peeked byte", n, b[:n], err)
	}
}

func TestPeek_PeerCloseIsClosed(t *testing.T) {
	client, server := tcpPair(t)
	_ = server.Close()
	waitPeek(t, client, peekClosed)
}

func TestPeek_ClosedLocalConnIsUnknown(t *testing.T) {
	client, _ := tcpPair(t)
	_ = client.Close()
	if got := peek(client); got != peekUnknown {
		t.Errorf("peek(locally closed) = %v, want peekUnknown", got)
	}
}

func TestPeek_UnwrapsTLS(t *testing.T) {
	cert := generateTestTLSCert(t)
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatalf("parse cert: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(leaf)

	rawClient, rawServer := tcpPair(t)
	srv := tls.Server(rawServer, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
	cli := tls.Client(rawClient, &tls.Config{RootCAs: pool, ServerName: "127.0.0.1", MinVersion: tls.VersionTLS12})
	errCh := make(chan error, 1)
	go func() { errCh <- srv.HandshakeContext(t.Context()) }()
	if err := cli.HandshakeContext(t.Context()); err != nil {
		t.Fatalf("client handshake: %v", err)
	}
	if err := <-errCh; err != nil {
		t.Fatalf("server handshake: %v", err)
	}
	// TLS 1.3 servers may send session tickets after the handshake; drain them
	// so the socket is idle, then the peek must see through *tls.Conn.
	_ = cli.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	var b [1]byte
	_, _ = cli.Read(b[:])
	_ = cli.SetReadDeadline(time.Time{})
	waitPeek(t, cli, peekEmpty)
}
