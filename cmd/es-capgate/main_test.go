package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// fixture writes the gate's CA and password files, plus a stale socket a
// crash would leave, into a short directory: a Unix socket path is limited to
// about 100 bytes, more than t.TempDir() leaves on macOS.
func fixture(t *testing.T, up *httptest.Server) options {
	t.Helper()
	dir, err := os.MkdirTemp("", "capgate") //nolint:usetesting // see above: t.TempDir() is too long for a socket path.
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	o := options{
		socket:       filepath.Join(dir, "http.sock"),
		upstream:     up.URL,
		caFile:       filepath.Join(dir, "ca.crt"),
		username:     "capgate",
		passwordFile: filepath.Join(dir, "password"),
		capability:   "example.com/cap/es",
		users:        "operator_admin, operator",
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: up.Certificate().Raw})
	for path, content := range map[string][]byte{o.caFile: certPEM, o.passwordFile: []byte("s3cret\n"), o.socket: nil} {
		if werr := os.WriteFile(path, content, 0o600); werr != nil {
			t.Fatal(werr)
		}
	}
	return o
}

// get asks the gate on its socket as a holder of the operator grant, retrying
// while the gate starts.
func get(t *testing.T, sock string) (int, string) {
	t.Helper()
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://gate/", http.NoBody)
	req.Header.Set("Tailscale-App-Capabilities", `{"example.com/cap/es":[{"user":"operator"}]}`)
	resp, err := waitFor(t, socketClient(sock), req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	return resp.StatusCode, string(body)
}

// socketClient dials the gate's Unix socket whatever the URL says.
func socketClient(sock string) *http.Client {
	return &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", sock)
		},
	}}
}

// waitFor sends req, retrying while the gate starts listening.
func waitFor(t *testing.T, client *http.Client, req *http.Request) (*http.Response, error) {
	t.Helper()
	var lastErr error
	for range 50 {
		resp, err := client.Do(req)
		if err == nil {
			return resp, nil
		}
		lastErr = err
		time.Sleep(20 * time.Millisecond)
	}
	return nil, lastErr
}

// TestEndToEnd runs the gate on a Unix socket in front of a TLS upstream
// that, like the cluster, offers only the hybrid post-quantum group.
//
// Guards: G5, G6
func TestEndToEnd(t *testing.T) {
	var gotUser, gotRunAs string
	up := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotUser, _, _ = r.BasicAuth()
		gotRunAs = r.Header.Get("Es-Security-Runas-User")
		_, _ = io.WriteString(w, `{"cluster_name":"datasets"}`)
	}))
	up.TLS = &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}}
	up.StartTLS()
	t.Cleanup(up.Close)

	o := fixture(t, up)
	logger := slog.New(slog.DiscardHandler)
	gate, err := build(&o, logger)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- serve(ctx, o.socket, gate, logger) }()

	status, body := get(t, o.socket)
	if status != http.StatusOK || !strings.Contains(body, "datasets") {
		t.Fatalf("status %d: %s", status, body)
	}
	if gotUser != "capgate" || gotRunAs != "operator" {
		t.Errorf("upstream saw user %q run_as %q", gotUser, gotRunAs)
	}
	if fi, serr := os.Stat(o.socket); serr != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("socket: %v %v, want mode 0600", fi, serr)
	}

	cancel()
	if serr := <-done; serr != nil {
		t.Errorf("serve: %v", serr)
	}
}

func TestBuildRejects(t *testing.T) {
	dir := t.TempDir()
	ca := filepath.Join(dir, "ca.crt")
	_ = os.WriteFile(ca, []byte("not a certificate"), 0o600)
	for name, o := range map[string]options{
		"http upstream": {upstream: "http://127.0.0.1:9200"},
		"no CA":         {upstream: "https://127.0.0.1:9200", caFile: filepath.Join(dir, "missing")},
		"empty CA":      {upstream: "https://127.0.0.1:9200", caFile: ca},
	} {
		if _, err := build(&o, slog.Default()); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestVersion(t *testing.T) {
	var out bytes.Buffer
	if code := run([]string{"-version"}, &out, io.Discard); code != 0 || !strings.HasPrefix(out.String(), "es-capgate ") {
		t.Errorf("exit %d, output %q", code, out.String())
	}
}

func TestRunExitCodes(t *testing.T) {
	up := httptest.NewTLSServer(http.NotFoundHandler())
	t.Cleanup(up.Close)
	o := fixture(t, up)
	valid := []string{
		"-upstream", o.upstream, "-ca-file", o.caFile, "-password-file", o.passwordFile,
		"-capability", o.capability, "-users", o.users,
	}
	for name, tc := range map[string]struct {
		args []string
		want int
	}{
		"help":                {[]string{"-h"}, 0},
		"unknown flag":        {[]string{"-nope"}, 2},
		"positional argument": {append(slices.Clone(valid), "stray"), 2},
		"no password file":    {append(slices.Clone(valid), "-password-file", filepath.Join(t.TempDir(), "missing")), 2},
		"empty users":         {append(slices.Clone(valid), "-users", " , "), 2},
		"socket unreachable":  {append(slices.Clone(valid), "-socket", filepath.Join(t.TempDir(), "missing", "http.sock")), 1},
	} {
		t.Run(name, func(t *testing.T) {
			var stderr bytes.Buffer
			if got := run(tc.args, io.Discard, &stderr); got != tc.want {
				t.Errorf("exit %d, want %d; stderr: %s", got, tc.want, stderr.String())
			}
		})
	}
}

func TestVersionFromBuildInfo(t *testing.T) {
	for _, tc := range []struct{ linked, module, want string }{
		{"v1.2.3", "v9.9.9", "v1.2.3"},
		{"dev", "v1.2.3", "v1.2.3"},
		{"dev", "(devel)", "dev"},
		{"dev", "", "dev"},
	} {
		if got := resolveVersion(tc.linked, tc.module); got != tc.want {
			t.Errorf("resolveVersion(%q, %q) = %q, want %q", tc.linked, tc.module, got, tc.want)
		}
	}
}

// TestUpstreamTLS checks the gate refuses an upstream -ca-file does not
// vouch for, one whose certificate does not name the -upstream host, and one
// that cannot speak TLS 1.3.
//
// Guards: G5
func TestUpstreamTLS(t *testing.T) {
	trusted := httptest.NewTLSServer(http.NotFoundHandler())
	t.Cleanup(trusted.Close)
	// httptest's servers share one certificate; this one has its own.
	other := httptest.NewUnstartedServer(http.NotFoundHandler())
	other.TLS = &tls.Config{Certificates: []tls.Certificate{selfSigned(t)}}
	other.StartTLS()
	t.Cleanup(other.Close)
	old := httptest.NewUnstartedServer(http.NotFoundHandler())
	old.TLS = &tls.Config{MaxVersion: tls.VersionTLS12}
	old.StartTLS()
	t.Cleanup(old.Close)

	// httptest's certificate names 127.0.0.1, ::1 and example.com.
	otherHost := strings.Replace(trusted.URL, "127.0.0.1", "localhost", 1)
	for name, upstream := range map[string]string{"other CA": other.URL, "other host": otherHost, "TLS 1.2": old.URL} {
		t.Run(name, func(t *testing.T) {
			o := fixture(t, trusted)
			o.upstream = upstream
			logger := slog.New(slog.DiscardHandler)
			gate, err := build(&o, logger)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(t.Context())
			done := make(chan error, 1)
			go func() { done <- serve(ctx, o.socket, gate, logger) }()
			if status, body := get(t, o.socket); status != http.StatusBadGateway {
				t.Errorf("status %d, want 502: %s", status, body)
			}
			cancel()
			<-done
		})
	}
}

// selfSigned is a certificate for 127.0.0.1 that no other test trusts.
func selfSigned(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// TestUpstreamTransport pins what TestUpstreamTLS cannot observe from
// loopback: no proxy from the environment, -ca-file as the only roots, and
// the post-quantum group as the only one offered.
//
// Guards: G5
func TestUpstreamTransport(t *testing.T) {
	roots := x509.NewCertPool()
	tr, err := upstreamTransport(roots)
	if err != nil {
		t.Fatal(err)
	}
	if tr.Proxy != nil {
		t.Error("Proxy is set: HTTPS_PROXY would divert the upstream")
	}
	c := tr.TLSClientConfig
	if c == nil || c.RootCAs != roots || c.InsecureSkipVerify || c.MinVersion != tls.VersionTLS13 ||
		!slices.Equal(c.CurvePreferences, []tls.CurveID{tls.X25519MLKEM768}) {
		t.Errorf("TLS config %+v, want TLS 1.3, X25519MLKEM768 only, -ca-file roots", c)
	}
}

// TestLogLinesCannotBeForged sends values a caller controls, each holding a
// newline followed by a JSON object, through the gate's real logger: every
// record stays one line, and nothing the caller sent becomes a field.
//
// Guards: G4
func TestLogLinesCannotBeForged(t *testing.T) {
	up := httptest.NewTLSServer(http.NotFoundHandler())
	t.Cleanup(up.Close)
	o := fixture(t, up)
	var logs bytes.Buffer
	logger := newLogger(&logs)
	gate, err := build(&o, logger)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- serve(ctx, o.socket, gate, logger) }()

	const forged = `{"forged":true}`
	client := socketClient(o.socket)
	for _, tc := range []struct{ path, caps string }{
		// The path, decoded: /x\n{"forged":true}
		{"/x%0A" + url.PathEscape(forged), `{"example.com/cap/es":[{"user":"operator"}]}`},
		// The refusal reason quotes the unknown user, newline and all.
		{"/", `{"example.com/cap/es":[{"user":"x\n` + strings.ReplaceAll(forged, `"`, `\"`) + `"}]}`},
	} {
		req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://gate"+tc.path, http.NoBody)
		req.Header.Set("Tailscale-App-Capabilities", tc.caps)
		resp, err := waitFor(t, client, req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}

	requests := 0
	for line := range strings.Lines(logs.String()) {
		var record map[string]any
		if err := json.Unmarshal([]byte(line), &record); err != nil {
			t.Fatalf("log line is not one JSON record: %q", line)
		}
		if _, ok := record["forged"]; ok {
			t.Errorf("caller-controlled value became a field: %q", line)
		}
		if record["msg"] == "request" {
			requests++
		}
	}
	if requests != 2 {
		t.Errorf("%d request records, want 2:\n%s", requests, logs.String())
	}
}
