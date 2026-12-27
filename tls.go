package main

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// Files of the bridge's certificate folder, a mounted Secret.
const (
	certFile = "tls.crt"
	keyFile  = "tls.key"
	caFile   = "ca.crt"
)

// Gameplane gives each of its parts a certificate that names the part in one
// URI, spiffe://gameplane.internal/ns/<namespace>/part/<role>. This is the
// reading half of Gameplane's pki module, which this repository does not
// import. Per-server names (…/server/<name>/part/<role>) never match: no part
// of a game server sends audit events.
const (
	identityScheme = "spiffe"
	identityHost   = "gameplane.internal"
	senderRole     = "api"
)

// intakeTLS returns the configuration of the intake: HTTPS that lets in the
// Gameplane API and nobody else. The files are read again for each new
// connection, so a renewed certificate needs no restart. It fails when they
// are not usable now, since there is no plain port to fall back to.
func intakeTLS(dir string) (*tls.Config, error) {
	if dir == "" {
		return nil, fmt.Errorf("%s is required: the folder with %s, %s and %s", envPKIDir, certFile, keyFile, caFile)
	}
	load := func() (*tls.Config, error) { return loadIntakeTLS(dir) }
	config, err := againIfMissing(load)
	if err != nil {
		return nil, err
	}
	config.GetConfigForClient = func(*tls.ClientHelloInfo) (*tls.Config, error) { return againIfMissing(load) }
	return config, nil
}

func loadIntakeTLS(dir string) (*tls.Config, error) {
	// Kubernetes swaps the "..data" link when it renews a mounted Secret.
	// Reading behind it keeps the three files from one generation.
	if generation, err := filepath.EvalSymlinks(filepath.Join(dir, "..data")); err == nil {
		dir = generation
	}
	files := map[string][]byte{}
	for _, name := range []string{certFile, keyFile, caFile} {
		data, err := fs.ReadFile(os.DirFS(dir), name)
		if err != nil {
			return nil, fmt.Errorf("read the bridge's certificate %s: %w", filepath.Join(dir, name), err)
		}
		files[name] = data
	}
	cert, err := tls.X509KeyPair(files[certFile], files[keyFile])
	if err != nil {
		return nil, fmt.Errorf("load the bridge's certificate from %s: %w", dir, err)
	}
	callers := x509.NewCertPool()
	if !callers.AppendCertsFromPEM(files[caFile]) {
		return nil, fmt.Errorf("%s holds no certificate", filepath.Join(dir, caFile))
	}
	return &tls.Config{
		MinVersion:       tls.VersionTLS13,
		Certificates:     []tls.Certificate{cert},
		ClientCAs:        callers,
		ClientAuth:       tls.RequireAndVerifyClientCert,
		VerifyConnection: fromAPI,
		NextProtos:       []string{"h2", "http/1.1"},
		// A resumed session would skip the check against current trust.
		SessionTicketsDisabled: true,
	}, nil
}

// fromAPI refuses every caller that is not the Gameplane API. The chain of its
// certificate is already verified here.
func fromAPI(state tls.ConnectionState) error {
	if len(state.PeerCertificates) == 0 {
		return errors.New("client certificate required")
	}
	leaf := state.PeerCertificates[0]
	if role := roleOf(leaf); role != senderRole {
		return fmt.Errorf("caller %q (role %q) may not send events", leaf.Subject.CommonName, role)
	}
	return nil
}

// roleOf returns the role a certificate names, or "".
func roleOf(cert *x509.Certificate) string {
	if len(cert.URIs) != 1 {
		return ""
	}
	uri := cert.URIs[0]
	if uri.Scheme != identityScheme || uri.Host != identityHost || uri.User != nil || uri.RawQuery != "" || uri.Fragment != "" {
		return ""
	}
	path := strings.Split(uri.Path, "/")
	if len(path) != 5 || path[0] != "" || path[1] != "ns" || path[2] == "" || path[3] != "part" {
		return ""
	}
	return path[4]
}
