package capgate

import (
	"bytes"
	"encoding/json/v2"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

const testCap = "example.com/cap/es"

// upstream records the headers of the last request it saw.
type upstream struct {
	srv  *httptest.Server
	last http.Header
	path string
	hits int
}

func newUpstream(t *testing.T) *upstream {
	t.Helper()
	u := &upstream{}
	u.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u.last, u.path = r.Header.Clone(), r.URL.RequestURI()
		u.hits++
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	t.Cleanup(u.srv.Close)
	return u
}

func newGate(t *testing.T, up *upstream, passThrough bool, logs io.Writer) *Gate {
	t.Helper()
	target, _ := url.Parse(up.srv.URL)
	if logs == nil {
		logs = io.Discard
	}
	g, err := New(Config{
		Upstream:    target,
		Logger:      slog.New(slog.NewJSONHandler(logs, nil)),
		Username:    "capgate",
		Password:    "s3cret",
		Capability:  testCap,
		Users:       []string{"operator_admin", "operator", "dagster_datasets"},
		PassThrough: passThrough,
	})
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func caps(users ...string) string {
	grants := make([]map[string]string, 0, len(users))
	for _, u := range users {
		grants = append(grants, map[string]string{"user": u})
	}
	b, _ := json.Marshal(map[string]any{testCap: grants, "example.com/cap/other": []any{map[string]any{}}})
	return string(b)
}

func do(g *Gate, h http.Header) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, "/ds-all/_search?q=x", http.NoBody)
	for k, vs := range h {
		for _, v := range vs {
			req.Header.Add(k, v)
		}
	}
	rec := httptest.NewRecorder()
	g.ServeHTTP(rec, req)
	return rec
}

func basic(user, pass string) string {
	r := httptest.NewRequest(http.MethodGet, "/", http.NoBody)
	r.SetBasicAuth(user, pass)
	return r.Header.Get("Authorization")
}

// Guards: G1, G3
func TestRunAsFromGrant(t *testing.T) {
	up := newUpstream(t)
	g := newGate(t, up, false, nil)
	rec := do(g, http.Header{
		capabilitiesHeader:       {caps("dagster_datasets")},
		loginHeader:              {"ada@example.com"},
		"Tailscale-User-Name":    {"Ada"},
		"Authorization":          {basic("someone", "else")},
		"Es-Security-Runas-User": {"operator_admin", "operator"},
		// Elasticsearch acts on these as identities of their own.
		"Es-Secondary-Authorization": {basic("someone", "else")},
		"Es-Client-Authentication":   {"SharedSecret x"},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body)
	}
	if got := up.last.Get("Authorization"); got != basic("capgate", "s3cret") {
		t.Errorf("Authorization = %q, want the gate's own", got)
	}
	if got := up.last.Values(runAsHeader); len(got) != 1 || got[0] != "dagster_datasets" {
		t.Errorf("run_as = %q, want [dagster_datasets]", got)
	}
	for name := range up.last {
		if strings.HasPrefix(name, "Tailscale-") || name == "Es-Secondary-Authorization" || name == "Es-Client-Authentication" {
			t.Errorf("forwarded %s", name)
		}
	}
	if up.path != "/ds-all/_search?q=x" {
		t.Errorf("path = %q", up.path)
	}
}

// Guards: G1
func TestPrecedence(t *testing.T) {
	up := newUpstream(t)
	g := newGate(t, up, false, nil)
	for _, order := range [][]string{{"operator", "operator_admin"}, {"operator_admin", "operator"}} {
		rec := do(g, http.Header{capabilitiesHeader: {caps(order...)}})
		if rec.Code != http.StatusOK {
			t.Fatalf("%v: status %d", order, rec.Code)
		}
		if got := up.last.Get(runAsHeader); got != "operator_admin" {
			t.Errorf("%v: run_as %q, want operator_admin", order, got)
		}
	}
}

// Guards: G1, G2
func TestRefusals(t *testing.T) {
	cases := map[string]http.Header{
		"no header":                     {},
		"empty header":                  {capabilitiesHeader: {" "}},
		"other capability":              {capabilitiesHeader: {`{"example.com/cap/other":[{"user":"operator"}]}`}},
		"empty grant list":              {capabilitiesHeader: {`{"` + testCap + `":[]}`}},
		"two headers":                   {capabilitiesHeader: {caps("operator"), caps("operator")}},
		"malformed":                     {capabilitiesHeader: {`{"` + testCap + `":`}},
		"grant not a list":              {capabilitiesHeader: {`{"` + testCap + `":{"user":"operator"}}`}},
		"unknown user":                  {capabilitiesHeader: {caps("elastic")}},
		"unknown beside ok":             {capabilitiesHeader: {caps("operator_admin", "elastic")}},
		"grant without user":            {capabilitiesHeader: {`{"` + testCap + `":[{}]}`}},
		"password without pass-through": {"Authorization": {basic("dagster_datasets", "pw")}},
		"capability twice": {capabilitiesHeader: {
			`{"` + testCap + `":[{"user":"elastic"}],"` + testCap + `":[{"user":"operator"}]}`,
		}},
		"user twice in a grant": {capabilitiesHeader: {`{"` + testCap + `":[{"user":"elastic","user":"operator"}]}`}},
		"user in other case":    {capabilitiesHeader: {`{"` + testCap + `":[{"USER":"operator"}]}`}},
	}
	for name, h := range cases {
		t.Run(name, func(t *testing.T) {
			up := newUpstream(t)
			rec := do(newGate(t, up, false, nil), h)
			if rec.Code != http.StatusForbidden {
				t.Fatalf("status %d, want 403", rec.Code)
			}
			if up.hits != 0 {
				t.Error("request reached the upstream")
			}
			var body esError
			if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || body.Error.Type != "security_exception" {
				t.Errorf("body %s, want an Elasticsearch security_exception", rec.Body)
			}
		})
	}
}

// Guards: G1, G3
func TestPassThrough(t *testing.T) {
	up := newUpstream(t)
	g := newGate(t, up, true, nil)
	auth := basic("dagster_datasets", "pw")
	rec := do(g, http.Header{
		"Authorization":              {auth},
		"Es-Security-Runas-User":     {"operator_admin"},
		"Es-Secondary-Authorization": {basic("operator_admin", "pw")},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d", rec.Code)
	}
	if got := up.last.Get("Authorization"); got != auth {
		t.Errorf("Authorization = %q, want the client's", got)
	}
	for _, name := range []string{runAsHeader, "Es-Secondary-Authorization"} {
		if got := up.last.Get(name); got != "" {
			t.Errorf("forwarded the client's %s %q", name, got)
		}
	}

	// A grant wins over the client's own password.
	do(g, http.Header{"Authorization": {auth}, capabilitiesHeader: {caps("operator")}})
	if got := up.last.Get("Authorization"); got != basic("capgate", "s3cret") {
		t.Errorf("with a grant, Authorization = %q", got)
	}

	// Pass-through admits a password, not a bad grant.
	if rec := do(g, http.Header{"Authorization": {auth}, capabilitiesHeader: {caps("elastic")}}); rec.Code != http.StatusForbidden {
		t.Errorf("unknown user with a password: status %d, want 403", rec.Code)
	}
	if rec := do(g, http.Header{}); rec.Code != http.StatusForbidden {
		t.Errorf("nothing at all: status %d, want 403", rec.Code)
	}
}

// Guards: G4
func TestLogLine(t *testing.T) {
	up := newUpstream(t)
	var logs bytes.Buffer
	g := newGate(t, up, false, &logs)
	do(g, http.Header{
		capabilitiesHeader: {caps("operator")},
		loginHeader:        {"ada@example.com"},
		"X-Forwarded-For":  {"10.0.0.9, 100.64.0.7"},
		"Authorization":    {basic("someone", "client-pw")},
	})
	do(g, http.Header{capabilitiesHeader: {caps("elastic")}})

	lines := strings.Split(strings.TrimSpace(logs.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("%d log lines, want 2:\n%s", len(lines), logs.String())
	}
	var ok, refused map[string]any
	_ = json.Unmarshal([]byte(lines[0]), &ok)
	_ = json.Unmarshal([]byte(lines[1]), &refused)
	want := map[string]any{
		"login": "ada@example.com", "client": "100.64.0.7", "user": "operator", "mode": "run_as",
		"method": "GET", "path": "/ds-all/_search", "status": float64(200),
	}
	for k, v := range want {
		if ok[k] != v {
			t.Errorf("%s = %v, want %v", k, ok[k], v)
		}
	}
	if refused["mode"] != "refused" || refused["status"] != float64(403) || !strings.Contains(refused["reason"].(string), "elastic") {
		t.Errorf("refusal logged as %v", refused)
	}
	for _, secret := range []string{"s3cret", basic("someone", "client-pw"), "q=x"} {
		if strings.Contains(logs.String(), secret) {
			t.Errorf("log holds %q", secret)
		}
	}
}

func TestUpstreamDown(t *testing.T) {
	up := newUpstream(t)
	g := newGate(t, up, false, nil)
	up.srv.Close()
	if rec := do(g, http.Header{capabilitiesHeader: {caps("operator")}}); rec.Code != http.StatusBadGateway {
		t.Errorf("status %d, want 502", rec.Code)
	}
}

func TestNewRejectsUselessConfig(t *testing.T) {
	target, _ := url.Parse("https://127.0.0.1:9200")
	good := Config{Upstream: target, Username: "u", Password: "p", Capability: testCap, Users: []string{"a"}}
	if _, err := New(good); err != nil {
		t.Fatalf("good config: %v", err)
	}
	for name, mutate := range map[string]func(*Config){
		"upstream":   func(c *Config) { c.Upstream = nil },
		"password":   func(c *Config) { c.Password = "" },
		"capability": func(c *Config) { c.Capability = "" },
		"users":      func(c *Config) { c.Users = nil },
	} {
		c := good
		mutate(&c)
		if _, err := New(c); err == nil {
			t.Errorf("no %s: accepted", name)
		}
	}
}
