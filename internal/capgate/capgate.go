// Package capgate is a reverse proxy in front of Elasticsearch that turns a
// Tailscale app capability into an Elasticsearch identity.
//
// tailscale serve terminates TLS for the cluster's Service and forwards each
// request with the caller's grants in Tailscale-App-Capabilities. The gate
// reads the one Elasticsearch user the grants name, authenticates to
// Elasticsearch as itself and asks to act as that user (run_as). The cluster
// then applies that user's role; the gate decides nothing beyond which user.
package capgate

import (
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"
)

const (
	capabilitiesHeader = "Tailscale-App-Capabilities"
	loginHeader        = "Tailscale-User-Login"
	runAsHeader        = "Es-Security-Runas-User"
)

// identityHeaders are the headers besides Authorization that Elasticsearch
// reads an identity from. None of them may come from the client: the gate's
// credential and run_as are the only identity a forwarded request carries.
var identityHeaders = []string{
	runAsHeader,
	"Es-Secondary-Authorization",
	"Es-Client-Authentication",
}

// Config is what a Gate needs. Users is both the allowlist and the precedence
// order: a caller whose grants name several users acts as the one listed
// first.
type Config struct {
	Upstream   *url.URL
	Transport  http.RoundTripper
	Logger     *slog.Logger
	Username   string
	Password   string
	Capability string
	Users      []string
	// PassThrough forwards a request that has no grant but carries its own
	// Authorization unchanged, for clients that still log in with a password.
	PassThrough bool
}

// Gate is the proxy. Build it with New.
type Gate struct {
	proxy *httputil.ReverseProxy
	log   *slog.Logger
	cfg   Config
}

type mode string

const (
	modeRunAs       mode = "run_as"
	modePassThrough mode = "pass_through"
	modeRefused     mode = "refused"
)

type decisionKey struct{}

type decision struct {
	user string
	mode mode
}

var (
	errNoGrant     = errors.New("no grant for the capability")
	errTwoHeaders  = errors.New("more than one " + capabilitiesHeader + " header")
	errMalformed   = errors.New("malformed " + capabilitiesHeader)
	errUnknownUser = errors.New("grant names a user not on the allowlist")
)

// New builds a Gate. It fails on a config that could never admit anyone.
func New(cfg Config) (*Gate, error) {
	switch {
	case cfg.Upstream == nil:
		return nil, errors.New("no upstream")
	case cfg.Username == "" || cfg.Password == "":
		return nil, errors.New("no upstream credentials")
	case cfg.Capability == "":
		return nil, errors.New("no capability")
	case len(cfg.Users) == 0:
		return nil, errors.New("no users")
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	g := &Gate{cfg: cfg, log: cfg.Logger}
	g.proxy = &httputil.ReverseProxy{
		Rewrite:      g.rewrite,
		Transport:    cfg.Transport,
		ErrorHandler: g.upstreamError,
		ErrorLog:     slog.NewLogLogger(cfg.Logger.Handler(), slog.LevelWarn),
	}
	return g, nil
}

// resolve returns the one user the caller's grants allow.
func (g *Gate) resolve(h http.Header) (string, error) {
	values := h.Values(capabilitiesHeader)
	// serve sets exactly one; a second came from somewhere else.
	if len(values) > 1 {
		return "", errTwoHeaders
	}
	if len(values) == 0 || strings.TrimSpace(values[0]) == "" {
		return "", errNoGrant
	}
	// encoding/json/v2 refuses what v1 would quietly resolve: a duplicate
	// name (which grant did the policy mean?) and a name in another case.
	var caps map[string]jsontext.Value
	if err := json.Unmarshal([]byte(values[0]), &caps); err != nil {
		return "", errMalformed
	}
	raw, ok := caps[g.cfg.Capability]
	if !ok {
		return "", errNoGrant
	}
	var grants []struct {
		User string `json:"user"`
	}
	if err := json.Unmarshal(raw, &grants); err != nil {
		return "", errMalformed
	}
	best := -1
	for _, gr := range grants {
		i := slices.Index(g.cfg.Users, gr.User)
		if i < 0 {
			// A grant naming a user the gate does not know is a policy
			// mistake; refuse rather than quietly use another grant.
			return "", fmt.Errorf("%w: %q", errUnknownUser, gr.User)
		}
		if best < 0 || i < best {
			best = i
		}
	}
	if best < 0 {
		return "", errNoGrant
	}
	return g.cfg.Users[best], nil
}

func (g *Gate) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	rec := &recorder{ResponseWriter: w, status: http.StatusOK}
	d := decision{mode: modeRunAs}
	user, err := g.resolve(r.Header)
	switch {
	case err == nil:
		d.user = user
	case errors.Is(err, errNoGrant) && g.cfg.PassThrough && r.Header.Get("Authorization") != "":
		d.mode = modePassThrough
	default:
		d.mode = modeRefused
		refuse(rec, err)
	}
	if d.mode != modeRefused {
		g.proxy.ServeHTTP(rec, r.WithContext(context.WithValue(r.Context(), decisionKey{}, d)))
	}
	attrs := []slog.Attr{
		slog.String("login", r.Header.Get(loginHeader)),
		slog.String("client", clientIP(r)),
		slog.String("mode", string(d.mode)),
		slog.String("user", d.user),
		slog.String("method", r.Method),
		slog.String("path", r.URL.Path),
		slog.Int("status", rec.status),
		slog.Int64("bytes", rec.bytes),
		slog.Int64("duration_ms", time.Since(start).Milliseconds()),
	}
	if err != nil && d.mode == modeRefused {
		attrs = append(attrs, slog.String("reason", err.Error()))
	}
	g.log.LogAttrs(r.Context(), slog.LevelInfo, "request", attrs...)
}

func (g *Gate) rewrite(pr *httputil.ProxyRequest) {
	d, ok := pr.In.Context().Value(decisionKey{}).(decision)
	pr.SetURL(g.cfg.Upstream)
	for name := range pr.Out.Header {
		if strings.HasPrefix(name, "Tailscale-") {
			pr.Out.Header.Del(name)
		}
	}
	for _, name := range identityHeaders {
		pr.Out.Header.Del(name)
	}
	if ok && d.mode == modePassThrough {
		return
	}
	pr.Out.Header.Del("Authorization")
	// Without a decision the request goes out with no credentials at all,
	// and the cluster refuses it.
	if !ok || d.user == "" {
		return
	}
	pr.Out.SetBasicAuth(g.cfg.Username, g.cfg.Password)
	pr.Out.Header.Set(runAsHeader, d.user)
}

func (g *Gate) upstreamError(w http.ResponseWriter, r *http.Request, err error) {
	g.log.LogAttrs(r.Context(), slog.LevelWarn, "upstream", slog.String("error", err.Error()))
	writeError(w, http.StatusBadGateway, "upstream_exception", "Elasticsearch is unreachable")
}

// refuse answers in Elasticsearch's error shape, so clients report it as
// they would a refusal from the cluster.
func refuse(w http.ResponseWriter, err error) {
	reason := "no Tailscale grant for this cluster"
	if !errors.Is(err, errNoGrant) {
		reason = err.Error()
	}
	writeError(w, http.StatusForbidden, "security_exception", reason)
}

type esErrorCause struct {
	Type   string `json:"type"`
	Reason string `json:"reason"`
}

type esError struct {
	Error  esErrorCause `json:"error"`
	Status int          `json:"status"`
}

func writeError(w http.ResponseWriter, status int, kind, reason string) {
	body, err := json.Marshal(esError{Error: esErrorCause{Type: kind, Reason: reason}, Status: status})
	if err != nil {
		body = []byte(`{"status":500}`)
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

// clientIP is the caller's tailnet address: the last X-Forwarded-For entry,
// the one serve appends.
func clientIP(r *http.Request) string {
	xff := r.Header.Values("X-Forwarded-For")
	if len(xff) == 0 {
		return ""
	}
	last := xff[len(xff)-1]
	ip, err := netip.ParseAddr(strings.TrimSpace(last[strings.LastIndexByte(last, ',')+1:]))
	if err != nil {
		return ""
	}
	return ip.String()
}

type recorder struct {
	http.ResponseWriter

	status int
	bytes  int64
	wrote  bool
}

func (r *recorder) WriteHeader(status int) {
	if !r.wrote {
		r.status, r.wrote = status, true
	}
	r.ResponseWriter.WriteHeader(status)
}

func (r *recorder) Write(b []byte) (int, error) {
	r.wrote = true
	n, err := r.ResponseWriter.Write(b)
	r.bytes += int64(n)
	return n, err
}

func (r *recorder) Unwrap() http.ResponseWriter { return r.ResponseWriter }
