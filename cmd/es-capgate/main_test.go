package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/pem"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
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
	client := &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", sock)
		},
	}}
	var lastErr error
	for range 50 {
		req, _ := http.NewRequest(http.MethodGet, "http://gate/", http.NoBody)
		req.Header.Set("Tailscale-App-Capabilities", `{"example.com/cap/es":[{"user":"operator"}]}`)
		resp, err := client.Do(req)
		if err == nil {
			body, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			return resp.StatusCode, string(body)
		}
		lastErr = err
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal(lastErr)
	return 0, ""
}

// TestEndToEnd runs the gate on a Unix socket in front of a TLS upstream
// that, like the cluster, offers only the hybrid post-quantum group.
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
	ctx, cancel := context.WithCancel(context.Background())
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
