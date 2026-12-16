// Command audit-syslog-bridge is a tiny, generic HTTP-JSON → syslog relay. It
// accepts an HTTP POST whose body is a single JSON document and re-emits that
// document as an RFC 5424 syslog message to a configured collector (TCP, TCP
// over TLS, or UDP).
//
// It exists so Gameplane's audit webhook sink (which POSTs each audit event as
// JSON) can reach a syslog/SIEM endpoint, but it is deliberately
// schema-agnostic: it forwards the received body as the syslog MSG without
// parsing it (only trimming surrounding whitespace and replacing control
// characters with spaces), so it works for any JSON webhook source, not just
// audit events.
//
// Layout: config.go (environment and startup checks), syslog.go (RFC 5424
// formatting and RFC 6587 framing), forwarder.go (collector connection),
// server.go (HTTP intake and lifecycle), peek_*.go (connection liveness peek).
package main

import (
	"context"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
)

// Version is set at build time via -ldflags "-X main.Version=...".
var Version = "dev"

// run wires OS signal handling to serve. main's thin wrapper; the testable
// lifecycle lives in serve.
func run(cfg config) error {
	if err := requireAuth(cfg); err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return serve(ctx, cfg)
}

func main() {
	err := checkEnv()
	if err == nil {
		err = run(loadConfig())
	}
	if err != nil {
		slog.Error("audit-syslog-bridge exited", "err", err)
		os.Exit(1)
	}
}
