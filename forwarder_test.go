package main

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"
)

// closedTCPAddr returns a loopback address with nothing listening on it.
func closedTCPAddr(t *testing.T) string {
	t.Helper()
	lc := &net.ListenConfig{}
	ln, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func TestForwarder_DialErrorNamesTarget(t *testing.T) {
	addr := closedTCPAddr(t)
	f := newForwarder(networkTCP, addr, false, time.Second)
	err := f.send(t.Context(), []byte("1 x"))
	if err == nil {
		t.Fatal("send to a closed port succeeded")
	}
	if want := "dial tcp/" + addr; !strings.Contains(err.Error(), want) {
		t.Errorf("error %q does not contain %q", err, want)
	}
	if f.conn != nil {
		t.Error("forwarder kept a connection after a failed dial")
	}
}

func TestForwarder_SendCancelledBeforeGate(t *testing.T) {
	f := newForwarder(networkTCP, closedTCPAddr(t), false, time.Second)
	f.gate <- struct{}{} // another send holds the connection
	defer func() { <-f.gate }()

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	err := f.send(ctx, []byte("1 x"))
	if err == nil || !strings.Contains(err.Error(), "wait for syslog connection") {
		t.Fatalf("send = %v, want a wait-for-connection error", err)
	}
}

func TestForwarder_UDPIsAlwaysAlive(t *testing.T) {
	f := newForwarder(networkUDP, "127.0.0.1:9", false, time.Second)
	// alive must not touch the connection for datagrams, so a nil conn is fine.
	if !f.alive() {
		t.Error("alive() = false for a UDP forwarder")
	}
}

func TestForwarder_DropConnForgetsConnection(t *testing.T) {
	client, peer := net.Pipe()
	defer peer.Close()
	f := newForwarder(networkTCP, "pipe", false, time.Second)
	f.conn = client

	f.dropConn()
	if f.conn != nil {
		t.Fatal("dropConn left the connection set")
	}
	if _, err := client.Write([]byte("x")); err == nil {
		t.Error("dropConn did not close the connection")
	}
}

func TestForwarder_UDPSendDialsOnce(t *testing.T) {
	lc := &net.ListenConfig{}
	pc, err := lc.ListenPacket(t.Context(), "udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	defer pc.Close()

	f := newForwarder(networkUDP, pc.LocalAddr().String(), false, time.Second)
	if err := f.send(t.Context(), []byte("msg")); err != nil {
		t.Fatalf("first send: %v", err)
	}
	first := f.conn
	for i := range 3 {
		if err := f.send(t.Context(), []byte("msg")); err != nil {
			t.Fatalf("send %d: %v", i, err)
		}
		if f.conn != first {
			t.Fatalf("UDP forwarder redialed on send %d", i)
		}
	}
	_ = f.conn.Close()
}

func TestNewForwarder_Fields(t *testing.T) {
	f := newForwarder(networkTCP, "collector:514", true, 3*time.Second)
	if f.network != networkTCP || f.addr != "collector:514" || !f.useTLS || f.dialTimeout != 3*time.Second {
		t.Errorf("newForwarder fields = %+v", f)
	}
	if cap(f.gate) != 1 {
		t.Errorf("gate capacity = %d, want 1", cap(f.gate))
	}
	if f.conn != nil || f.tlsConfig != nil {
		t.Error("newForwarder must not dial or set a TLS override")
	}
}
