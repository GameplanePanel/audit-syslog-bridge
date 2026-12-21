package main

import (
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// oversizeBody fits the intake limit (maxBody), but with the syslog header in
// front the record exceeds the 65,507 bytes one IPv4 UDP datagram can carry.
var oversizeBody = strings.Repeat("a", 65500)

// udpSink listens for datagrams on loopback.
func udpSink(t *testing.T) net.PacketConn {
	t.Helper()
	lc := &net.ListenConfig{}
	pc, err := lc.ListenPacket(t.Context(), "udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	return pc
}

func udpServer(t *testing.T, addr string) *server {
	t.Helper()
	s, err := newServer(config{
		syslogAddr: addr, network: networkUDP, appName: "gp",
		facility: "local0", severity: "info", hostname: "h", dialTimeout: 2 * time.Second,
	})
	if err != nil {
		t.Fatalf("newServer: %v", err)
	}
	t.Cleanup(func() {
		if s.fwd.conn != nil {
			_ = s.fwd.conn.Close()
		}
	})
	return s
}

func postBody(t *testing.T, s *server, body string) *httptest.ResponseRecorder {
	t.Helper()
	rr := httptest.NewRecorder()
	s.handle(rr, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/", strings.NewReader(body)))
	return rr
}

func TestHandle_OversizeUDPRecordIs413(t *testing.T) {
	s := udpServer(t, udpSink(t).LocalAddr().String())
	rr := postBody(t, s, oversizeBody)
	if rr.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("status = %d, want 413", rr.Code)
	}
	if !strings.Contains(rr.Body.String(), "too large") {
		t.Errorf("body = %q, want it to say the record is too large", rr.Body.String())
	}
}

func TestHandle_OversizeUDPRecordKeepsConnection(t *testing.T) {
	pc := udpSink(t)
	s := udpServer(t, pc.LocalAddr().String())

	// Open the connection with a record that fits, so a drop or redial during
	// the oversized one shows up as a different f.conn.
	if rr := postBody(t, s, `{"n":1}`); rr.Code != http.StatusNoContent {
		t.Fatalf("first POST: status = %d, want 204", rr.Code)
	}
	conn := s.fwd.conn
	if conn == nil {
		t.Fatal("no connection after the first POST")
	}
	if rr := postBody(t, s, oversizeBody); rr.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized POST: status = %d, want 413", rr.Code)
	}
	if s.fwd.conn != conn {
		t.Error("the oversized record replaced or dropped the connection")
	}
	if rr := postBody(t, s, `{"n":2}`); rr.Code != http.StatusNoContent {
		t.Fatalf("POST after the 413: status = %d, want 204", rr.Code)
	}
	if s.fwd.conn != conn {
		t.Error("the forwarder redialed after the oversized record")
	}

	// The sink holds exactly the two records that fit, in order.
	if err := pc.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatalf("set read deadline: %v", err)
	}
	buf := make([]byte, 4096)
	for _, want := range []string{`{"n":1}`, `{"n":2}`} {
		n, _, err := pc.ReadFrom(buf)
		if err != nil {
			t.Fatalf("waiting for %s: %v", want, err)
		}
		if got := string(buf[:n]); !strings.HasSuffix(got, want) {
			t.Errorf("sink got %q, want a record ending in %s", got, want)
		}
	}
}

func TestForwarder_OversizeUDPSendIsRecordTooLarge(t *testing.T) {
	f := newForwarder(networkUDP, udpSink(t).LocalAddr().String(), false, time.Second)
	t.Cleanup(func() {
		if f.conn != nil {
			_ = f.conn.Close()
		}
	})
	err := f.send(t.Context(), []byte(strings.Repeat("a", 65508)))
	if !errors.Is(err, errRecordTooLarge) {
		t.Fatalf("send error = %v, want errRecordTooLarge", err)
	}
	if !strings.Contains(err.Error(), f.addr) {
		t.Errorf("send error %q does not name the collector", err)
	}
	if f.conn == nil {
		t.Error("send dropped the healthy UDP connection")
	}
}
