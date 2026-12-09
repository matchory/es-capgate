package capgate

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

var (
	guaranteeHeading = regexp.MustCompile(`^### (G\d+):`)
	guardsComment    = regexp.MustCompile(`(?m)^\s*// Guards: (.+)$`)
	guaranteeID      = regexp.MustCompile(`\bG\d+\b`)
)

// TestEveryGuaranteeIsGuarded keeps SECURITY.md and the tests in step: each
// guarantee it lists has a test that says "Guards: Gn", and no test claims
// a guarantee it does not list.
func TestEveryGuaranteeIsGuarded(t *testing.T) {
	root := filepath.Join("..", "..")
	listed := listedGuarantees(t, filepath.Join(root, "SECURITY.md"))
	guarded := guardedGuarantees(t, root)
	for id, path := range guarded {
		if !slices.Contains(listed, id) {
			t.Errorf("%s guards %s, which SECURITY.md does not list", path, id)
		}
	}
	for _, id := range listed {
		if _, ok := guarded[id]; !ok {
			t.Errorf("%s has no test: add one with a // Guards: %s comment", id, id)
		}
	}
}

// listedGuarantees returns the IDs of the "### Gn:" headings in doc. A
// heading that starts like one but does not parse fails the test rather
// than going unenforced.
func listedGuarantees(t *testing.T, doc string) []string {
	t.Helper()
	src, err := os.ReadFile(doc)
	if err != nil {
		t.Fatal(err)
	}
	listed, malformed := parseGuarantees(string(src))
	for _, heading := range malformed {
		t.Errorf("%s: %q is not a guarantee heading; write it as \"### Gn: Title\"", doc, heading)
	}
	if len(listed) == 0 {
		t.Fatalf("%s lists no guarantees", doc)
	}
	return listed
}

// parseGuarantees returns the IDs of doc's guarantee headings, and every
// "### G" heading that is not one.
func parseGuarantees(doc string) (ids, malformed []string) {
	for line := range strings.Lines(doc) {
		line = strings.TrimRight(line, "\r\n")
		if !strings.HasPrefix(line, "### G") {
			continue
		}
		if m := guaranteeHeading.FindStringSubmatch(line); m != nil {
			ids = append(ids, m[1])
		} else {
			malformed = append(malformed, line)
		}
	}
	return ids, malformed
}

// guardedGuarantees maps each ID a "// Guards:" comment in a test under
// root names to one file that names it.
func guardedGuarantees(t *testing.T, root string) map[string]string {
	t.Helper()
	guarded := map[string]string{}
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		switch {
		case err != nil:
			return err
		case d.IsDir() && path != root && strings.HasPrefix(d.Name(), "."):
			return fs.SkipDir // .git and tool state hold no tests
		case d.IsDir() || !strings.HasSuffix(path, "_test.go"):
			return nil
		}
		src, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		for _, m := range guardsComment.FindAllStringSubmatch(string(src), -1) {
			for _, id := range guaranteeID.FindAllString(m[1], -1) {
				guarded[id] = path
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return guarded
}

func TestParseGuarantees(t *testing.T) {
	doc := "## Security model\n\n### G1: One\n\ntext\n\n### G2 — Two\n\n### G3:Three\n\n### Gx: Four\n\n#### G9: not a guarantee heading\n"
	ids, malformed := parseGuarantees(doc)
	if !slices.Equal(ids, []string{"G1", "G3"}) {
		t.Errorf("ids = %q, want [G1 G3]", ids)
	}
	if !slices.Equal(malformed, []string{"### G2 — Two", "### Gx: Four"}) {
		t.Errorf("malformed = %q, want the G2 and Gx headings", malformed)
	}
}
