package main

import (
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// intake starts the bridge's intake with the certificate of dir and counts
// the requests that get through.
func intake(t *testing.T, dir string) (string, *atomic.Int32) {
	t.Helper()
	config, err := intakeTLS(dir)
	if err != nil {
		t.Fatal(err)
	}
	var served atomic.Int32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { served.Add(1) }))
	srv.TLS = config
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv.URL, &served
}

// post sends one event with the certificate of dir, or without one when it is
// empty, and returns the error of the connection.
func post(t *testing.T, ca *testCA, dir, url string) error {
	t.Helper()
	config := &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: x509.NewCertPool(), ServerName: "localhost"}
	config.RootCAs.AddCert(ca.cert)
	if dir != "" {
		cert, err := tls.LoadX509KeyPair(filepath.Join(dir, certFile), filepath.Join(dir, keyFile))
		if err != nil {
			t.Fatal(err)
		}
		config.Certificates = []tls.Certificate{cert}
	}
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: config, DisableKeepAlives: true}, Timeout: 5 * time.Second}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, url, strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	res, err := client.Do(req)
	if err != nil {
		return err
	}
	return res.Body.Close()
}

func TestIntakeLetsInTheAPIOnly(t *testing.T) {
	ca := newTestCA(t)
	url, served := intake(t, ca.folder(t, identityOf("audit-bridge")))
	if err := post(t, ca, ca.folder(t, identityOf("api")), url); err != nil || served.Load() != 1 {
		t.Fatalf("the API was refused: %v", err)
	}
	for name, dir := range map[string]string{
		"no certificate":   "",
		"another part":     ca.folder(t, identityOf("web")),
		"part of a server": ca.folder(t, "spiffe://gameplane.internal/ns/games/server/mc/part/api"),
		"no namespace":     ca.folder(t, "spiffe://gameplane.internal/ns//part/api"),
		"another scheme":   ca.folder(t, "https://gameplane.internal/ns/a/part/api"),
		"no identity":      ca.folder(t, ""),
		"another install":  newTestCA(t).folder(t, identityOf("api")),
	} {
		if err := post(t, ca, dir, url); err == nil {
			t.Errorf("%s: let in", name)
		}
	}
	if n := served.Load(); n != 1 {
		t.Errorf("%d requests got through, want 1", n)
	}
}

func TestIntakeNeedsItsCertificate(t *testing.T) {
	if _, err := intakeTLS(""); err == nil || !strings.Contains(err.Error(), envPKIDir) {
		t.Errorf("no folder: %v", err)
	}
	dir := newTestCA(t).folder(t, identityOf("audit-bridge"))
	for _, name := range []string{caFile, certFile} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("damaged"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := intakeTLS(dir); err == nil {
			t.Errorf("a damaged %s was accepted", name)
		}
	}
	if err := os.Remove(filepath.Join(dir, keyFile)); err != nil {
		t.Fatal(err)
	}
	if _, err := intakeTLS(dir); err == nil || !strings.Contains(err.Error(), keyFile) {
		t.Errorf("the message does not name the missing file: %v", err)
	}
	err := serve(t.Context(), config{syslogAddr: "127.0.0.1:9", network: networkTCP, facility: "local0", severity: "info"})
	if err == nil || !strings.Contains(err.Error(), envPKIDir) {
		t.Errorf("serve without a certificate: %v", err)
	}
}

func TestHealthPortAnswersAStatusOnly(t *testing.T) {
	handler := newHealthServer(":0").Handler
	for _, tc := range []struct {
		method, path string
		status       int
		body         string
	}{
		{http.MethodGet, "/healthz", http.StatusOK, "ok"},
		{http.MethodPost, "/healthz", http.StatusMethodNotAllowed, ""},
		{http.MethodPost, "/", http.StatusNotFound, ""},
		{http.MethodGet, "/", http.StatusNotFound, ""},
	} {
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, httptest.NewRequestWithContext(t.Context(), tc.method, tc.path, strings.NewReader("{}")))
		if rr.Code != tc.status || rr.Body.String() != tc.body {
			t.Errorf("%s %s = %d %q, want %d %q", tc.method, tc.path, rr.Code, rr.Body.String(), tc.status, tc.body)
		}
	}
}
