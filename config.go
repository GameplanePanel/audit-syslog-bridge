package main

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"time"
)

// Environment variable names read by loadConfig.
const (
	envListenAddr     = "LISTEN_ADDR"
	envHealthAddr     = "HEALTH_ADDR"
	envPKIDir         = "PKI_DIR"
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
// ALLOW_UNAUTHENTICATED) on. checkEnv refuses any SYSLOG_TLS value other than
// envTrue, envFalse or empty, so a typo cannot silently mean plaintext.
const (
	envTrue  = "true"
	envFalse = "false"
)

// Collector transports accepted in SYSLOG_NETWORK.
const (
	networkTCP = "tcp"
	networkUDP = "udp"
)

// Defaults for unset environment variables, and the fixed collector dial (and
// per-frame write) timeout.
const (
	defaultListenAddr  = ":8515"
	defaultHealthAddr  = ":8081"
	defaultNetwork     = networkTCP
	defaultAppName     = "gameplane-audit"
	defaultFacility    = "local0"
	defaultSeverity    = "info"
	defaultDialTimeout = 5 * time.Second
)

type config struct {
	listen string
	// health is the address of the plain port for the kubelet's probe, which
	// answers a status only.
	health string
	// pkiDir holds the bridge's certificate and the authority of its callers.
	pkiDir     string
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
		health:      envOr(envHealthAddr, defaultHealthAddr),
		pkiDir:      envOr(envPKIDir, ""),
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

// checkEnv rejects a SYSLOG_TLS value that loadConfig would otherwise silently
// read as "off". SYSLOG_TLS must be true, false or empty: a value such as
// "TRUE" or "yes" used to fall back to plaintext without a warning.
func checkEnv() error {
	switch v := os.Getenv(envSyslogTLS); v {
	case "", envTrue, envFalse:
		return nil
	default:
		return fmt.Errorf("SYSLOG_TLS must be true or false, got %q", v)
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
