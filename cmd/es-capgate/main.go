// Command es-capgate serves the capgate proxy on a Unix socket for
// tailscale serve to forward to. See README.md.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"runtime"
	"runtime/debug"
	"strings"
	"syscall"
	"time"

	"github.com/matchory/es-capgate/internal/capgate"
)

// version is set at link time with -ldflags="-X main.version=...". A build
// that does not set it, such as go install, reports its module version.
var version = "dev"

type options struct {
	socket       string
	upstream     string
	caFile       string
	username     string
	passwordFile string
	capability   string
	users        string
	passThrough  bool
	version      bool
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	var o options
	fs := flag.NewFlagSet("es-capgate", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&o.socket, "socket", "/run/es-capgate/http.sock", "Unix socket to listen on")
	fs.StringVar(&o.upstream, "upstream", "", "Elasticsearch base URL, https://host:9200")
	fs.StringVar(&o.caFile, "ca-file", "", "PEM CA bundle that verifies the upstream")
	fs.StringVar(&o.username, "username", "capgate", "Elasticsearch user the gate logs in as")
	fs.StringVar(&o.passwordFile, "password-file", "", "file holding that user's password")
	fs.StringVar(&o.capability, "capability", "", "app capability to read, e.g. example.com/cap/es")
	fs.StringVar(&o.users, "users", "", "comma-separated users a grant may name, highest precedence first")
	fs.BoolVar(&o.passThrough, "pass-through", false, "forward grantless requests that carry their own Authorization")
	fs.BoolVar(&o.version, "version", false, "print the version and exit")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "es-capgate: unexpected argument %q\n", fs.Arg(0))
		return 2
	}
	v := version
	if info, ok := debug.ReadBuildInfo(); ok {
		v = resolveVersion(version, info.Main.Version)
	}
	if o.version {
		fmt.Fprintf(stdout, "es-capgate %s (%s)\n", v, runtime.Version())
		return 0
	}

	logger := newLogger(stdout)
	logger.Info("starting", slog.String("version", v))
	gate, err := build(&o, logger)
	if err != nil {
		fmt.Fprintf(stderr, "es-capgate: %v\n", err)
		return 2
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := serve(ctx, o.socket, gate, logger); err != nil {
		fmt.Fprintf(stderr, "es-capgate: %v\n", err)
		return 1
	}
	return 0
}

// newLogger writes one JSON object per line. JSON escapes newlines and
// control characters in the values a caller controls (path, login, the
// refusal reason), so a caller cannot start a log line of their own.
func newLogger(w io.Writer) *slog.Logger {
	return slog.New(slog.NewJSONHandler(w, nil))
}

// resolveVersion prefers the version the linker set, then the module version
// go install records, and otherwise keeps "dev".
func resolveVersion(linked, module string) string {
	if linked != "dev" || module == "" || module == "(devel)" {
		return linked
	}
	return module
}

func build(o *options, logger *slog.Logger) (*capgate.Gate, error) {
	upstream, err := url.Parse(o.upstream)
	if err != nil || upstream.Scheme != "https" || upstream.Host == "" {
		return nil, fmt.Errorf("-upstream %q: want https://host:port", o.upstream)
	}
	pem, err := os.ReadFile(o.caFile)
	if err != nil {
		return nil, fmt.Errorf("-ca-file: %w", err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("-ca-file %s: no certificates", o.caFile)
	}
	password, err := os.ReadFile(o.passwordFile)
	if err != nil {
		return nil, fmt.Errorf("-password-file: %w", err)
	}

	transport, err := upstreamTransport(roots)
	if err != nil {
		return nil, err
	}

	var users []string
	for u := range strings.SplitSeq(o.users, ",") {
		if u = strings.TrimSpace(u); u != "" {
			users = append(users, u)
		}
	}
	return capgate.New(capgate.Config{
		Upstream:    upstream,
		Transport:   transport,
		Logger:      logger,
		Username:    o.username,
		Password:    strings.TrimRight(string(password), "\r\n"),
		Capability:  o.capability,
		Users:       users,
		PassThrough: o.passThrough,
	})
}

// upstreamTransport is the client side of the connection to Elasticsearch:
// direct, whatever the environment says about proxies, and verified against
// roots alone.
func upstreamTransport(roots *x509.CertPool) (*http.Transport, error) {
	transport, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		return nil, errors.New("default transport is not an *http.Transport")
	}
	transport = transport.Clone()
	transport.Proxy = nil
	transport.MaxIdleConnsPerHost = 32
	// The cluster offers TLS 1.3 with the hybrid post-quantum group only.
	transport.TLSClientConfig = &tls.Config{
		MinVersion:       tls.VersionTLS13,
		RootCAs:          roots,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
	}
	return transport, nil
}

func serve(ctx context.Context, socket string, h http.Handler, logger *slog.Logger) error {
	// A socket left by a crash would make Listen fail.
	if err := os.Remove(socket); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "unix", socket)
	if err != nil {
		return err
	}
	// The directory decides who may connect; the socket adds nothing to it.
	if err := os.Chmod(socket, 0o600); err != nil {
		_ = ln.Close()
		return err
	}
	srv := &http.Server{
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       2 * time.Minute,
		ErrorLog:          slog.NewLogLogger(logger.Handler(), slog.LevelWarn),
	}
	errc := make(chan error, 1)
	go func() { errc <- srv.Serve(ln) }()
	logger.Info("listening", slog.String("socket", socket))

	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	shutdown, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	return srv.Shutdown(shutdown)
}
