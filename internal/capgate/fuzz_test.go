package capgate

import (
	"errors"
	"net/http"
	"net/url"
	"slices"
	"testing"
)

// FuzzResolve feeds arbitrary capability headers to resolve. Whatever the
// header holds, resolve must not panic, must only ever name a user on the
// allowlist, and must refuse when serve's header is followed by a second one.
// Guards: G1, G2
func FuzzResolve(f *testing.F) {
	for _, seed := range []string{
		"",
		" ",
		"null",
		"[]",
		`{}`,
		caps("operator"),
		caps("operator", "operator_admin"),
		caps("elastic"),
		`{"` + testCap + `":[{}]}`,
		`{"` + testCap + `":null}`,
		`{"` + testCap + `":{"user":"operator"}}`,
		`{"` + testCap + `":[{"user":"operator"}],"` + testCap + `":[{"user":"elastic"}]}`,
		`{"` + testCap + `":[{"user":"operator","user":"elastic"}]}`,
		`{"` + testCap + `":[{"user":["operator"]}]}`,
	} {
		f.Add(seed)
	}
	users := []string{"operator_admin", "operator", "dagster_datasets"}
	target, _ := url.Parse("https://127.0.0.1:9200")
	g, err := New(Config{Upstream: target, Username: "u", Password: "p", Capability: testCap, Users: users})
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, header string) {
		h := http.Header{}
		h.Add(capabilitiesHeader, header)
		user, err := g.resolve(h)
		if err == nil && !slices.Contains(users, user) {
			t.Fatalf("resolve(%q) = %q, not on the allowlist", header, user)
		}
		if err != nil && user != "" {
			t.Fatalf("resolve(%q) = %q with error %v", header, user, err)
		}

		h.Add(capabilitiesHeader, header)
		if _, err := g.resolve(h); !errors.Is(err, errTwoHeaders) {
			t.Fatalf("two headers %q: err = %v, want errTwoHeaders", header, err)
		}
	})
}
