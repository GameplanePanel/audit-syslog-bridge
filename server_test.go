package main

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestAuthMatches(t *testing.T) {
	cases := []struct {
		got, want string
		match     bool
	}{
		{"Bearer secret", "Bearer secret", true},
		{"Bearer secret ", "Bearer secret", false},
		{"bearer secret", "Bearer secret", false},
		{"", "Bearer secret", false},
		{"Bearer secret-and-more", "Bearer secret", false},
	}
	for _, c := range cases {
		if got := authMatches(c.got, c.want); got != c.match {
			t.Errorf("authMatches(%q, %q) = %v, want %v", c.got, c.want, got, c.match)
		}
	}
}

func TestNewServer_ResolvedFields(t *testing.T) {
	s, err := newServer(config{
		syslogAddr: "127.0.0.1:514", network: networkUDP, appName: "app",
		facility: "local7", severity: "debug", hostname: "node-1",
		authHeader: "Bearer t", dialTimeout: time.Second,
	})
	if err != nil {
		t.Fatalf("newServer: %v", err)
	}
	if s.pri != 191 || s.appName != "app" || s.hostname != "node-1" ||
		s.network != networkUDP || s.authHeader != "Bearer t" {
		t.Errorf("server = %+v", s)
	}
	if s.fwd == nil || s.fwd.addr != "127.0.0.1:514" || s.fwd.network != networkUDP {
		t.Errorf("forwarder = %+v", s.fwd)
	}
}

func TestNewServer_ErrorsNameTheVariable(t *testing.T) {
	base := config{syslogAddr: "127.0.0.1:514", network: networkTCP, facility: "local0", severity: "info"}
	cases := []struct {
		name   string
		mutate func(*config)
		want   string
	}{
		{"missing address", func(c *config) { c.syslogAddr = "" }, "SYSLOG_ADDR"},
		{"bad network", func(c *config) { c.network = "sctp" }, "SYSLOG_NETWORK"},
		{"TLS over UDP", func(c *config) { c.network = networkUDP; c.useTLS = true }, "SYSLOG_TLS"},
		{"bad facility", func(c *config) { c.facility = "local8" }, "FACILITY"},
		{"bad severity", func(c *config) { c.severity = "fatal" }, "SEVERITY"},
		{"bad app name", func(c *config) { c.appName = "a b" }, "APP_NAME"},
		{"bad hostname", func(c *config) { c.hostname = "a b" }, "SYSLOG_HOSTNAME"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cfg := base
			c.mutate(&cfg)
			_, err := newServer(cfg)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("newServer err = %v, want one naming %s", err, c.want)
			}
		})
	}
}

func TestRoutes_HealthzAnswersAnyMethod(t *testing.T) {
	s := &server{network: networkTCP, fwd: newForwarder(networkTCP, "127.0.0.1:1", false, time.Second)}
	h := s.routes()
	for _, m := range []string{http.MethodGet, http.MethodHead, http.MethodPost} {
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, httptest.NewRequestWithContext(context.Background(), m, healthzPath, nil))
		if rr.Code != http.StatusOK {
			t.Errorf("%s %s = %d, want 200", m, healthzPath, rr.Code)
		}
		if m != http.MethodHead && rr.Body.String() != healthzBody {
			t.Errorf("%s %s body = %q, want %q", m, healthzPath, rr.Body.String(), healthzBody)
		}
	}
}

func TestHandle_BodyOverLimitIs400(t *testing.T) {
	s := &server{network: networkTCP, fwd: newForwarder(networkTCP, "127.0.0.1:1", false, time.Second)}
	body := strings.NewReader(strings.Repeat("a", maxBody+1))
	rr := httptest.NewRecorder()
	s.handle(rr, httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/", body))
	if rr.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want 400", rr.Code)
	}
}

func TestHandle_TCPRecordIsOctetCounted(t *testing.T) {
	addr, got := tcpSyslogSink(t)
	s, err := newServer(config{
		syslogAddr: addr, network: networkTCP, appName: "app",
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
	rr := httptest.NewRecorder()
	req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/", strings.NewReader("  {\"a\":1}\n"))
	s.handle(rr, req)
	if rr.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want 204", rr.Code)
	}
	select {
	case frame := <-got:
		n, rest, ok := strings.Cut(frame, " ")
		if !ok || n == "" {
			t.Fatalf("frame %q has no octet count", frame)
		}
		if want := len(rest); n != strconv.Itoa(want) {
			t.Errorf("octet count %s, record is %d bytes", n, want)
		}
		if !strings.HasSuffix(rest, ` - - - {"a":1}`) {
			t.Errorf("record %q does not end with the trimmed body", rest)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("collector received nothing")
	}
}

func TestNewHTTPServer_UsesListenAddrAndHandler(t *testing.T) {
	h := http.NewServeMux()
	srv := newHTTPServer(config{listen: "127.0.0.1:1234"}, h)
	if srv.Addr != "127.0.0.1:1234" || srv.Handler != h {
		t.Errorf("server addr/handler = %q/%v", srv.Addr, srv.Handler)
	}
	if srv.ReadTimeout != defaultReadTimeout || srv.ReadHeaderTimeout != headerReadTimeout {
		t.Errorf("zero read timeout gave %v/%v", srv.ReadTimeout, srv.ReadHeaderTimeout)
	}
}

func TestNewHTTPServer_ShortReadTimeoutCapsHeaders(t *testing.T) {
	srv := newHTTPServer(config{readTimeout: 2 * time.Second}, http.NewServeMux())
	if srv.ReadHeaderTimeout != 2*time.Second {
		t.Errorf("ReadHeaderTimeout = %v, want 2s", srv.ReadHeaderTimeout)
	}
}

func TestServe_ListenErrorIsReturned(t *testing.T) {
	// Hold the port so ListenAndServe fails with "address already in use".
	lc := &net.ListenConfig{}
	ln, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	cfg := config{
		listen: ln.Addr().String(), health: "127.0.0.1:0", pkiDir: newTestCA(t).folder(t, identityOf("audit-bridge")),
		syslogAddr: "127.0.0.1:9", network: networkTCP,
		facility: "local0", severity: "info", dialTimeout: time.Second,
	}
	done := make(chan error, 1)
	go func() { done <- serve(t.Context(), cfg) }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("serve on a listen address in use returned nil")
		}
		if !strings.Contains(err.Error(), "address already in use") {
			t.Errorf("serve err = %v, want address already in use", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("serve did not return a listen error")
	}
}
