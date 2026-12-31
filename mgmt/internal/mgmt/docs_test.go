package mgmt

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

var reBraces = regexp.MustCompile(`\{[^}]*\}`)

// norm makes {imsi}, {key}, {path...} and {start,stop} groups all "{}", so a row may name a parameter its own way.
func norm(s string) string { return reBraces.ReplaceAllString(s, "{}") }

// TestDocsListEveryRoute keeps docs/MGMT-API.md honest: every route registered in server.go has a row in the table.
func TestDocsListEveryRoute(t *testing.T) {
	src, err := os.ReadFile("server.go")
	if err != nil {
		t.Fatal(err)
	}
	doc, err := os.ReadFile("../../../docs/MGMT-API.md")
	if err != nil {
		t.Fatal(err)
	}
	var rows []string
	for _, line := range strings.Split(string(doc), "\n") {
		if strings.HasPrefix(line, "|") {
			rows = append(rows, norm(line))
		}
	}
	re := regexp.MustCompile(`HandleFunc\("([A-Z]+) /api/v1(/[^"]*)"`)
	var missing []string
	for _, m := range re.FindAllStringSubmatch(string(src), -1) {
		method, path := m[1], norm(m[2])
		pathRe := regexp.MustCompile("[ `]" + regexp.QuoteMeta(path) + "([^A-Za-z0-9/_{}-]|$)")
		found := false
		for _, row := range rows {
			if strings.Contains(row, method) && pathRe.MatchString(row) {
				found = true
				break
			}
		}
		// the HA pair routes are the HA kit's: /ha, /ha/health and /ha/role are listed here
		if !found {
			missing = append(missing, method+" "+m[2])
		}
	}
	if len(missing) > 0 {
		t.Fatalf("docs/MGMT-API.md has no row for: %v", missing)
	}
}
