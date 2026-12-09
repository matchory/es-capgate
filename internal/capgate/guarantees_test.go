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
	guaranteeHeading = regexp.MustCompile(`(?m)^### (G\d+):`)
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

// listedGuarantees returns the IDs of the "### Gn:" headings in doc.
func listedGuarantees(t *testing.T, doc string) []string {
	t.Helper()
	src, err := os.ReadFile(doc)
	if err != nil {
		t.Fatal(err)
	}
	matches := guaranteeHeading.FindAllStringSubmatch(string(src), -1)
	if len(matches) == 0 {
		t.Fatalf("%s lists no guarantees", doc)
	}
	listed := make([]string, 0, len(matches))
	for _, m := range matches {
		listed = append(listed, m[1])
	}
	return listed
}

// guardedGuarantees maps each ID a "// Guards:" comment in a test under
// root names to one file that names it.
func guardedGuarantees(t *testing.T, root string) map[string]string {
	t.Helper()
	guarded := map[string]string{}
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, "_test.go") {
			return err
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
