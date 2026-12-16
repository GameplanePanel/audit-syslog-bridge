package main

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// A request queued behind a busy collector connection must get a 502 once the
// bridge's own forwarding deadline passes, even when the sender never cancels
// the request (the request context below never ends on its own).
func TestHandle_ForwardDeadlineWithoutSenderCancel(t *testing.T) {
	s := &server{
		network:        networkTCP,
		fwd:            newForwarder(networkTCP, "127.0.0.1:1", false, time.Second),
		forwardTimeout: 100 * time.Millisecond,
	}
	s.fwd.gate <- struct{}{} // another request holds the connection

	req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/", strings.NewReader(`{"a":1}`))
	rec := httptest.NewRecorder()
	done := make(chan struct{})
	start := time.Now()
	go func() {
		s.routes().ServeHTTP(rec, req)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("handler did not return; forwarding deadline was not enforced")
	}
	if rec.Code != http.StatusBadGateway {
		t.Errorf("status = %d, want %d", rec.Code, http.StatusBadGateway)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Errorf("handler took %s, want it bounded by the 100ms forwarding deadline", elapsed)
	}
}

func TestServer_DefaultForwardTimeout(t *testing.T) {
	if forwardTimeout <= defaultDialTimeout {
		t.Errorf("forwardTimeout %s must exceed the %s dial timeout so one dial and write fit", forwardTimeout, defaultDialTimeout)
	}
}

// A write into a collector that never drains must stop at the context's
// deadline when that comes before dialTimeout, and must not retry once the
// deadline has passed.
func TestForwarder_WriteStopsAtContextDeadline(t *testing.T) {
	lc := &net.ListenConfig{}
	ln, err := lc.Listen(t.Context(), networkTCP, "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	var (
		mu       sync.Mutex
		held     []net.Conn
		accepted int
	)
	acceptDone := make(chan struct{})
	go func() {
		defer close(acceptDone)
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			held = append(held, conn) // never read: the write blocks
			accepted++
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

	// dialTimeout alone would allow 30s per write; the context allows 200ms.
	f := newForwarder(networkTCP, ln.Addr().String(), false, 30*time.Second)
	ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
	defer cancel()
	frame := make([]byte, 64<<20) // larger than the loopback socket buffers

	errCh := make(chan error, 1)
	start := time.Now()
	go func() { errCh <- f.send(ctx, frame) }()
	select {
	case err = <-errCh:
	case <-time.After(10 * time.Second):
		t.Fatal("send did not return; the context deadline did not bound the write")
	}
	if err == nil {
		t.Fatal("want a deadline error, got nil")
	}
	var nerr net.Error
	if !errors.As(err, &nerr) || !nerr.Timeout() {
		t.Errorf("err = %v, want a timeout error", err)
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Errorf("send took %s, want it bounded by the 200ms context deadline", elapsed)
	}
	mu.Lock()
	defer mu.Unlock()
	if accepted > 1 {
		t.Errorf("collector saw %d connections, want at most 1 (no retry after the deadline)", accepted)
	}
	if f.conn != nil {
		t.Error("forwarder kept the failed connection")
	}
}
