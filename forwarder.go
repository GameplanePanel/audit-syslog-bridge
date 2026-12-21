package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"sync"
	"syscall"
	"time"
)

// peekState values returned by peek().
type peekState int

const (
	peekUnknown peekState = iota
	peekEmpty
	peekClosed
	peekPending
)

// livenessProbe is how long alive waits, in its timed-read fallback, for a
// pending close from the collector before the connection is reused. Collectors
// never write to a syslog stream, so a read that times out means the connection
// is still open.
const livenessProbe = 5 * time.Millisecond

// errRecordTooLarge reports a record that does not fit in one UDP datagram. The
// write fails the same way every time, so neither the bridge nor the sender
// should retry it.
var errRecordTooLarge = errors.New("record too large for one datagram")

// forwarder ships framed syslog messages over a lazily-dialed, reused
// connection. Writes are serialized; a failed write triggers one reconnect and
// retry before surfacing the error, except for a record too large for one UDP
// datagram, which can never be sent and leaves the socket healthy.
type forwarder struct {
	network     string
	addr        string
	useTLS      bool
	dialTimeout time.Duration

	// tlsConfig overrides the default client TLS config when set. Production
	// code leaves it nil; tests use it to trust a self-signed test collector
	// certificate instead of the system root pool.
	tlsConfig *tls.Config

	// gate is a one-slot semaphore taken before mu so a waiting request gives up
	// when its context ends instead of queuing forever behind a hung collector.
	gate chan struct{}

	mu   sync.Mutex
	conn net.Conn
}

func newForwarder(network, addr string, useTLS bool, dialTimeout time.Duration) *forwarder {
	return &forwarder{network: network, addr: addr, useTLS: useTLS, dialTimeout: dialTimeout, gate: make(chan struct{}, 1)}
}

func (f *forwarder) dial(ctx context.Context) error {
	var (
		c   net.Conn
		err error
	)
	if f.useTLS && f.network == networkTCP {
		cfg := f.tlsConfig
		if cfg == nil {
			cfg = &tls.Config{MinVersion: tls.VersionTLS12}
		}
		d := &tls.Dialer{NetDialer: &net.Dialer{Timeout: f.dialTimeout}, Config: cfg}
		c, err = d.DialContext(ctx, networkTCP, f.addr)
	} else {
		d := &net.Dialer{Timeout: f.dialTimeout}
		c, err = d.DialContext(ctx, f.network, f.addr)
	}
	if err != nil {
		return fmt.Errorf("dial %s/%s: %w", f.network, f.addr, err)
	}
	f.conn = c
	return nil
}

// dropConn closes the current connection and forgets it, so the next send
// dials afresh. The close error is irrelevant: the connection is discarded.
//
// A TLS connection is closed at the socket, without a close_notify alert:
// crypto/tls gives that alert its own 5 s write deadline, so after a write
// timed out against a collector that stopped reading, Close would block on
// the full socket for another 5 s past the forwarding deadline. Every drop
// follows a failed write or a collector that already closed, so the alert
// would not be read anyway.
func (f *forwarder) dropConn() {
	if tc, ok := f.conn.(*tls.Conn); ok {
		_ = tc.NetConn().Close()
	} else {
		_ = f.conn.Close()
	}
	f.conn = nil
}

func (f *forwarder) send(ctx context.Context, frame []byte) error {
	select {
	case f.gate <- struct{}{}:
	case <-ctx.Done():
		return fmt.Errorf("wait for syslog connection: %w", ctx.Err())
	}
	defer func() { <-f.gate }()
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.conn != nil && !f.alive() {
		slog.Info("syslog collector closed the connection; reconnecting",
			"network", f.network, "addr", f.addr)
		f.dropConn()
	}
	if f.conn == nil {
		if err := f.dial(ctx); err != nil {
			return err
		}
	}
	if err := f.write(ctx, frame); err != nil {
		if errors.Is(err, errRecordTooLarge) {
			return fmt.Errorf("write syslog %s/%s: %w", f.network, f.addr, err)
		}
		// The collector may have dropped a long-idle connection; reconnect once,
		// unless the request's forwarding deadline has already passed.
		f.dropConn()
		if ctx.Err() != nil {
			return fmt.Errorf("write syslog %s/%s: %w", f.network, f.addr, err)
		}
		if err := f.dial(ctx); err != nil {
			return err
		}
		if err := f.write(ctx, frame); err != nil {
			if !errors.Is(err, errRecordTooLarge) {
				f.dropConn()
			}
			return fmt.Errorf("write syslog %s/%s: %w", f.network, f.addr, err)
		}
	}
	return nil
}

// alive reports whether a reused stream connection is still open. When a
// collector closes an idle connection, its FIN (or RST) is already queued on
// the socket, and a write would still succeed locally while the frame is lost.
// A short read surfaces that close first, so send moves the frame to a fresh
// connection. Datagram connections have no such state and are always reused.
//
// The probe is best-effort, not a delivery guarantee: a close that has not
// reached the socket within livenessProbe goes unseen, and the next frame can
// be lost while send reports success (204). Syslog framing has no ack, so this
// window cannot be closed without a different transport protocol.
//
// On Linux, alive first attempts a zero-wait peek to avoid the 5ms blocking
// read on every healthy reused connection; only if the peek is inconclusive
// does it fall back to the timed read.
//
// Pending data (peekPending) is deliberately not treated as proof the
// connection is open: on TLS a collector close first queues a close_notify
// alert record ahead of the FIN, so the raw socket looks readable. Falling
// through to the timed read on f.conn lets crypto/tls consume the alert and
// return io.EOF, which reports the connection as closed.
func (f *forwarder) alive() bool {
	if f.network != networkTCP {
		return true
	}

	// Fast path on Linux: non-blocking peek avoids the 5ms blocking read.
	switch peek(f.conn) {
	case peekEmpty:
		return true
	case peekClosed:
		return false
	case peekUnknown, peekPending:
		// Inconclusive: fall through to the timed read below.
	}

	// Inconclusive or non-Linux: fall back to timed read.
	var one [1]byte
	_ = f.conn.SetReadDeadline(time.Now().Add(livenessProbe))
	_, err := f.conn.Read(one[:])
	_ = f.conn.SetReadDeadline(time.Time{})
	if err == nil {
		// The collector sent something unexpected; the connection is open.
		return true
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// write bounds a single frame write with a deadline. Without it, a collector
// that accepts the TCP connection but stops draining it would block Write
// forever while holding the connection, so every later POST would wait out its
// whole forwarding deadline and fail. The deadline is dialTimeout from now, or
// ctx's deadline when that comes first, so a write never outlives the request's
// overall forwarding deadline.
//
// A UDP write that fails with EMSGSIZE is returned as errRecordTooLarge.
func (f *forwarder) write(ctx context.Context, frame []byte) error {
	deadline := time.Now().Add(f.dialTimeout)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	_ = f.conn.SetWriteDeadline(deadline)
	_, err := f.conn.Write(frame)
	if f.network == networkUDP && errors.Is(err, syscall.EMSGSIZE) {
		return fmt.Errorf("%w: %w", errRecordTooLarge, err)
	}
	return err
}
