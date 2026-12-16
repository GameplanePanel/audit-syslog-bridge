package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"sync"
	"testing"
	"time"
)

// Dropping a TLS connection whose write timed out must not wait on the
// close_notify alert: crypto/tls gives that alert its own 5 s write deadline,
// which against a collector that stopped reading would push the 502 about
// 5 s past the forwarding deadline.
func TestForwarder_TLSDropAfterWriteTimeoutIsImmediate(t *testing.T) {
	cert := generateTestTLSCert(t)
	pool := x509.NewCertPool()
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatalf("parse leaf certificate: %v", err)
	}
	pool.AddCert(leaf)

	lc := &net.ListenConfig{}
	rawLn, err := lc.Listen(t.Context(), networkTCP, "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	ln := tls.NewListener(rawLn, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
	var (
		mu   sync.Mutex
		held []net.Conn
	)
	acceptDone := make(chan struct{})
	go func() {
		defer close(acceptDone)
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			// Finish the handshake, then never read again.
			if tc, ok := conn.(*tls.Conn); ok {
				_ = tc.HandshakeContext(t.Context())
			}
			mu.Lock()
			held = append(held, conn)
			mu.Unlock()
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		<-acceptDone
		mu.Lock()
		for _, c := range held {
			_ = c.Close()
		}
		mu.Unlock()
	})

	f := newForwarder(networkTCP, rawLn.Addr().String(), true, 30*time.Second)
	f.tlsConfig = &tls.Config{RootCAs: pool, ServerName: "127.0.0.1", MinVersion: tls.VersionTLS12}
	ctx, cancel := context.WithTimeout(t.Context(), 500*time.Millisecond)
	defer cancel()
	frame := make([]byte, 64<<20) // larger than the loopback socket buffers

	errCh := make(chan error, 1)
	start := time.Now()
	go func() { errCh <- f.send(ctx, frame) }()
	select {
	case err = <-errCh:
	case <-time.After(15 * time.Second):
		t.Fatal("send did not return")
	}
	if err == nil {
		t.Fatal("want a deadline error, got nil")
	}
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Errorf("send took %s, want it bounded by the 500ms context deadline (no 5 s close_notify wait)", elapsed)
	}
	if f.conn != nil {
		t.Error("connection kept after a failed write")
	}
}
