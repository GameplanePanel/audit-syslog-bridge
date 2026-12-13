package main

import (
	"strings"
	"testing"
)

func TestCheckEnv_SyslogTLSValues(t *testing.T) {
	for _, v := range []string{"", envTrue, envFalse} {
		t.Setenv(envSyslogTLS, v)
		if err := checkEnv(); err != nil {
			t.Errorf("SYSLOG_TLS=%q rejected: %v", v, err)
		}
	}
	for _, v := range []string{"TRUE", "True", "1", "yes", "on", " true"} {
		t.Setenv(envSyslogTLS, v)
		err := checkEnv()
		if err == nil {
			t.Errorf("SYSLOG_TLS=%q accepted; it would silently mean plaintext", v)
			continue
		}
		if !strings.Contains(err.Error(), "SYSLOG_TLS") {
			t.Errorf("error %q does not name SYSLOG_TLS", err)
		}
	}
}

func TestNewServer_MissingAddrErrorNamesNoFlag(t *testing.T) {
	_, err := newServer(config{network: networkTCP, facility: "local0", severity: "info"})
	if err == nil {
		t.Fatal("newServer accepted an empty SYSLOG_ADDR")
	}
	if got, want := err.Error(), "SYSLOG_ADDR is required"; got != want {
		t.Errorf("error = %q, want %q", got, want)
	}
}
