package main

import (
	"errors"
	"log/slog"
	"os"
	"time"
)

// Environment variable names read by loadConfig.
const (
	envListenAddr     = "LISTEN_ADDR"
	envSyslogAddr     = "SYSLOG_ADDR"
	envSyslogNetwork  = "SYSLOG_NETWORK"
	envSyslogTLS      = "SYSLOG_TLS"
	envAppName        = "APP_NAME"
	envFacility       = "FACILITY"
	envSeverity       = "SEVERITY"
	envSyslogHostname = "SYSLOG_HOSTNAME"
	envAuthHeader     = "AUTH_HEADER"
	envAllowUnauth    = "ALLOW_UNAUTHENTICATED"
)

// envTrue is the only value that turns a boolean switch (SYSLOG_TLS,
// ALLOW_UNAUTHENTICATED) on; anything else, including "TRUE" or "1", is off.
const envTrue = "true"

// Collector transports accepted in SYSLOG_NETWORK.
const (
	networkTCP = "tcp"
	networkUDP = "udp"
)

// Defaults for unset environment variables, and the fixed collector dial (and
// per-frame write) timeout.
const (
	defaultListenAddr  = ":8514"
	defaultNetwork     = networkTCP
	defaultAppName     = "gameplane-audit"
	defaultFacility    = "local0"
	defaultSeverity    = "info"
	defaultDialTimeout = 5 * time.Second
)

type config struct {
	listen     string
	syslogAddr string
	network    string // tcp | udp
	useTLS     bool
	appName    string
	facility   string
	severity   string
	hostname   string
	authHeader string
	// allowUnauth keeps the old open intake when AUTH_HEADER is empty. It
	// must be asked for explicitly (ALLOW_UNAUTHENTICATED=true).
	allowUnauth bool
	dialTimeout time.Duration
	readTimeout time.Duration
}

func loadConfig() config {
	return config{
		listen:      envOr(envListenAddr, defaultListenAddr),
		syslogAddr:  envOr(envSyslogAddr, ""),
		network:     envOr(envSyslogNetwork, defaultNetwork),
		useTLS:      envOr(envSyslogTLS, "") == envTrue,
		appName:     envOr(envAppName, defaultAppName),
		facility:    envOr(envFacility, defaultFacility),
		severity:    envOr(envSeverity, defaultSeverity),
		hostname:    envOr(envSyslogHostname, ""),
		authHeader:  envOr(envAuthHeader, ""),
		allowUnauth: envOr(envAllowUnauth, "") == envTrue,
		dialTimeout: defaultDialTimeout,
		readTimeout: defaultReadTimeout,
	}
}

// envOr returns the value of key when it is set (even to ""), else fallback.
func envOr(key, fallback string) string {
	if v, ok := os.LookupEnv(key); ok {
		return v
	}
	return fallback
}

// requireAuth refuses to start an intake anyone in the cluster could post
// forged audit records to: AUTH_HEADER must be set unless the operator opts in
// to an unauthenticated relay with ALLOW_UNAUTHENTICATED=true.
func requireAuth(cfg config) error {
	if cfg.authHeader == "" && !cfg.allowUnauth {
		return errors.New("AUTH_HEADER is required; set ALLOW_UNAUTHENTICATED=true to accept unauthenticated POSTs")
	}
	if cfg.authHeader == "" {
		slog.Warn("AUTH_HEADER is not set: accepting unauthenticated POSTs because ALLOW_UNAUTHENTICATED=true")
	}
	return nil
}
