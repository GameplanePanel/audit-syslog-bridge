package main

import (
	"testing"
)

func TestLoadConfig_ReadsEveryVariable(t *testing.T) {
	t.Setenv(envListenAddr, "127.0.0.1:9000")
	t.Setenv(envHealthAddr, "127.0.0.1:9001")
	t.Setenv(envPKIDir, "/pki")
	t.Setenv(envSyslogAddr, "collector:6514")
	t.Setenv(envSyslogNetwork, networkUDP)
	t.Setenv(envSyslogTLS, envTrue)
	t.Setenv(envAppName, "app")
	t.Setenv(envFacility, "auth")
	t.Setenv(envSeverity, "warning")
	t.Setenv(envSyslogHostname, "node-7")
	t.Setenv(envAuthHeader, "Bearer t")
	t.Setenv(envAllowUnauth, envTrue)

	cfg := loadConfig()
	want := config{
		listen: "127.0.0.1:9000", health: "127.0.0.1:9001", pkiDir: "/pki", syslogAddr: "collector:6514", network: networkUDP,
		useTLS: true, appName: "app", facility: "auth", severity: "warning",
		hostname: "node-7", authHeader: "Bearer t", allowUnauth: true,
		dialTimeout: defaultDialTimeout, readTimeout: defaultReadTimeout,
	}
	if cfg != want {
		t.Errorf("loadConfig() =\n %+v\nwant\n %+v", cfg, want)
	}
}

func TestLoadConfig_SyslogTLSNeedsExactTrue(t *testing.T) {
	for _, v := range []string{"", "false", "TRUE", "1", "yes"} {
		t.Setenv(envSyslogTLS, v)
		if loadConfig().useTLS {
			t.Errorf("SYSLOG_TLS=%q turned TLS on; only %q does", v, envTrue)
		}
	}
	t.Setenv(envSyslogTLS, envTrue)
	if !loadConfig().useTLS {
		t.Errorf("SYSLOG_TLS=%q did not turn TLS on", envTrue)
	}
}

func TestLoadConfig_FixedTimeouts(t *testing.T) {
	cfg := loadConfig()
	if cfg.dialTimeout != defaultDialTimeout || cfg.readTimeout != defaultReadTimeout {
		t.Errorf("timeouts = %v/%v, want %v/%v",
			cfg.dialTimeout, cfg.readTimeout, defaultDialTimeout, defaultReadTimeout)
	}
}

func TestEnvOr_SetButEmptyWins(t *testing.T) {
	t.Setenv("BRIDGE_TEST_EMPTY_KEY", "")
	if got := envOr("BRIDGE_TEST_EMPTY_KEY", "fallback"); got != "" {
		t.Errorf("envOr(set to empty) = %q, want empty string", got)
	}
}

func TestRequireAuth_TokenWithOptInIsAccepted(t *testing.T) {
	if err := requireAuth(config{authHeader: "Bearer x", allowUnauth: true}); err != nil {
		t.Fatalf("rejected a token with the opt-in also set: %v", err)
	}
}
