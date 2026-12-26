package main

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"time"
)

// maxBody bounds the inbound POST body. Audit events are small; this just stops
// a misdirected client from streaming something huge at us.
const maxBody = 64 << 10

// Intake time bounds. defaultReadTimeout caps how long one request (headers and
// body) may take to arrive; headerReadTimeout caps the header phase on its own;
// idleTimeout closes keep-alive connections that sit unused between requests.
// idleTimeout is longer than Go's default client idle timeout (90s), so a Go
// sender such as the API retires an idle connection before the bridge does.
// shutdownTimeout bounds the graceful drain once serve's context ends.
// forwardTimeout bounds the whole forward of one request: the wait for the
// collector connection, the dial, the write and the one reconnect and retry. It
// does not rely on the sender cancelling the request, so a sender with no
// client timeout cannot park requests behind a slow collector. It is twice the
// Gameplane API's 5 s webhook client timeout, so the API gives up first.
const (
	forwardTimeout     = 10 * time.Second
	defaultReadTimeout = 15 * time.Second
	headerReadTimeout  = 10 * time.Second
	idleTimeout        = 120 * time.Second
	shutdownTimeout    = 5 * time.Second
)

// healthzPath is the Kubernetes probe endpoint; it always answers healthzBody.
const (
	healthzPath = "/healthz"
	healthzBody = "ok"
)

// server holds the resolved relay configuration and the syslog forwarder.
type server struct {
	pri        int
	appName    string
	hostname   string
	network    string
	authHeader string
	fwd        *forwarder

	// forwardTimeout overrides the package forwardTimeout when positive; tests
	// set it to keep deadline checks fast. Zero uses the package value.
	forwardTimeout time.Duration
}

func newServer(cfg config) (*server, error) {
	if cfg.syslogAddr == "" {
		return nil, errors.New("SYSLOG_ADDR is required")
	}
	if cfg.network != networkTCP && cfg.network != networkUDP {
		return nil, fmt.Errorf("SYSLOG_NETWORK must be tcp or udp, got %q", cfg.network)
	}
	if cfg.useTLS && cfg.network != networkTCP {
		return nil, errors.New("SYSLOG_TLS requires SYSLOG_NETWORK=tcp")
	}
	fac, ok := facilities[cfg.facility]
	if !ok {
		return nil, fmt.Errorf("unknown FACILITY %q", cfg.facility)
	}
	sev, ok := severities[cfg.severity]
	if !ok {
		return nil, fmt.Errorf("unknown SEVERITY %q", cfg.severity)
	}
	if err := validateRFC5424Field(envAppName, cfg.appName, maxAppNameLen); err != nil {
		return nil, err
	}
	if err := validateRFC5424Field(envSyslogHostname, cfg.hostname, maxHostnameLen); err != nil {
		return nil, err
	}
	host := cfg.hostname
	if host == "" {
		host = fallbackHostname(os.Hostname)
	}
	return &server{
		pri:        priValue(fac, sev),
		appName:    cfg.appName,
		hostname:   host,
		network:    cfg.network,
		authHeader: cfg.authHeader,
		fwd:        newForwarder(cfg.network, cfg.syslogAddr, cfg.useTLS, cfg.dialTimeout),
	}, nil
}

func (s *server) routes() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc(healthzPath, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(healthzBody))
	})
	mux.HandleFunc("/", s.handle)
	return mux
}

func (s *server) handle(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if s.authHeader != "" &&
		!authMatches(r.Header.Get("Authorization"), s.authHeader) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
	if err != nil {
		// Log the cause: without this an operator seeing the API's audit-webhook
		// counter tick "failed" has nothing on the bridge side to explain the gap.
		slog.Warn("read request body", "err", err)
		http.Error(w, "read body", http.StatusBadRequest)
		return
	}
	msg := strings.TrimSpace(string(body))
	if msg == "" {
		http.Error(w, "empty body", http.StatusBadRequest)
		return
	}
	line := buildSyslog(s.pri, time.Now(), s.hostname, s.appName, msg)
	timeout := s.forwardTimeout
	if timeout <= 0 {
		timeout = forwardTimeout
	}
	ctx, cancel := context.WithTimeout(r.Context(), timeout)
	defer cancel()
	frame := frameFor(s.network, line)
	if err := s.fwd.send(ctx, frame); err != nil {
		if errors.Is(err, errRecordTooLarge) {
			// Permanent for this record: 413 tells the sender not to retry it.
			slog.Warn("record too large for syslog", "err", err, "bytes", len(frame))
			http.Error(w, "record too large for a udp datagram", http.StatusRequestEntityTooLarge)
			return
		}
		slog.Error("forward to syslog failed", "err", err)
		http.Error(w, "syslog forward failed", http.StatusBadGateway)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// authMatches compares the presented Authorization header with the configured
// value by SHA-256 digest, so the comparison time does not reveal the expected
// token's length.
func authMatches(got, want string) bool {
	g := sha256.Sum256([]byte(got))
	w := sha256.Sum256([]byte(want))
	return subtle.ConstantTimeCompare(g[:], w[:]) == 1
}

// serve builds the relay and runs its two servers, the intake over mTLS and
// the health port, until ctx is cancelled (then they drain within
// shutdownTimeout) or one of them fails.
func serve(ctx context.Context, cfg config) error {
	s, err := newServer(cfg)
	if err != nil {
		return err
	}
	srv := newHTTPServer(cfg, s.routes())
	if srv.TLSConfig, err = intakeTLS(cfg.pkiDir); err != nil {
		return err
	}
	health := newHealthServer(cfg.health)
	slog.Info("audit-syslog-bridge listening",
		"version", Version, "listen", cfg.listen, "syslog", cfg.syslogAddr,
		"network", cfg.network, "tls", cfg.useTLS, "app", cfg.appName)

	errCh := make(chan error, 2)
	run := func(listen func() error) {
		if err := listen(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}
	go run(func() error { return srv.ListenAndServeTLS("", "") })
	go run(health.ListenAndServe)

	var failed error
	select {
	case failed = <-errCh:
	case <-ctx.Done():
	}
	shutCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), shutdownTimeout)
	defer cancel()
	return errors.Join(failed, srv.Shutdown(shutCtx), health.Shutdown(shutCtx))
}

// newHealthServer builds the only plain port of the bridge. It answers GET on
// one path with a status and nothing else; no other handler may be added.
func newHealthServer(addr string) *http.Server {
	return &http.Server{
		Addr: addr,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.URL.Path != healthzPath:
				w.WriteHeader(http.StatusNotFound)
			case r.Method != http.MethodGet:
				w.WriteHeader(http.StatusMethodNotAllowed)
			default:
				_, _ = w.Write([]byte(healthzBody))
			}
		}),
		ReadHeaderTimeout: headerReadTimeout,
		ReadTimeout:       headerReadTimeout,
		IdleTimeout:       idleTimeout,
	}
}

// newHTTPServer builds the intake server with every phase of a request bounded
// in time: headers, the whole request (headers plus body), and keep-alive idle.
// A zero cfg.readTimeout falls back to defaultReadTimeout.
func newHTTPServer(cfg config, h http.Handler) *http.Server {
	readTimeout := cfg.readTimeout
	if readTimeout <= 0 {
		readTimeout = defaultReadTimeout
	}
	return &http.Server{
		Addr:              cfg.listen,
		Handler:           h,
		ReadHeaderTimeout: min(headerReadTimeout, readTimeout),
		ReadTimeout:       readTimeout,
		IdleTimeout:       idleTimeout,
	}
}
