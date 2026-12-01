//go:build chromeref

package bait

import (
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"
)

// The Chromium reference test (#16) runs a real Chromium-family browser
// with a new, empty profile in a temporary directory and records what it
// writes: which files, their modes, and each database's header, schema and
// meta rows. It runs on GitHub's macOS runners, which have Google Chrome
// preinstalled (browser-reference.yml), never against anyone's real
// profile. Run locally with
//
//	TRAPLINE_CHROME=/path/to/browser go test -tags chromeref -run ChromeReference -v ./internal/bait/

func chromePath(t *testing.T) string {
	t.Helper()
	if p := os.Getenv("TRAPLINE_CHROME"); p != "" {
		return p
	}
	p := "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
	if _, err := os.Stat(p); err != nil {
		t.Skip("no Chrome; set TRAPLINE_CHROME")
	}
	return p
}

// referenceProfile starts the browser on a fresh profile, loads a page that
// sets a persistent cookie, and waits for it to exit cleanly (--dump-dom).
func referenceProfile(t *testing.T) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "ref", Value: "1", MaxAge: 86400, Path: "/"})
		_, _ = fmt.Fprint(w, "<html><body>ok</body></html>")
	}))
	defer srv.Close()
	dir := filepath.Join(t.TempDir(), "profile")
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, chromePath(t), //nolint:gosec // the test's own browser path
		"--headless=new", "--user-data-dir="+dir, "--use-mock-keychain",
		"--no-first-run", "--no-default-browser-check", "--disable-sync",
		"--dump-dom", srv.URL)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("browser: %v\n%s", err, out)
	}
	return dir
}

func describeTree(t *testing.T, root string) []string {
	t.Helper()
	var out []string
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		depth := strings.Count(rel, string(filepath.Separator))
		if depth > 1 { // the top level and Default/ are enough
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		out = append(out, fmt.Sprintf("%v %8d %s", info.Mode(), info.Size(), rel))
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(out)
	return out
}

// keyTree lists every key path in a JSON document with its type, and the
// value of short scalars.
func keyTree(prefix string, v any, out *[]string) {
	switch x := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			keyTree(prefix+"."+k, x[k], out)
		}
	case []any:
		*out = append(*out, fmt.Sprintf("%s: list[%d]", prefix, len(x)))
	default:
		s := fmt.Sprintf("%v", x)
		if len(s) > 60 {
			s = s[:60] + "…"
		}
		*out = append(*out, fmt.Sprintf("%s: %T = %s", prefix, x, s))
	}
}

func TestChromeReference(t *testing.T) {
	dir := referenceProfile(t)
	if v, err := exec.Command(chromePath(t), "--version").Output(); err == nil { //nolint:gosec // as above
		t.Logf("browser: %s", strings.TrimSpace(string(v)))
	}
	t.Logf("files:\n%s", strings.Join(describeTree(t, dir), "\n"))

	for _, name := range []string{"Login Data", "Cookies", "Web Data"} {
		p := filepath.Join(dir, "Default", name)
		if _, err := os.Stat(p); err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		info := inspectDB(t, p)
		b, _ := json.MarshalIndent(info, "", "  ")
		t.Logf("%s:\n%s", name, b)
	}

	b, err := os.ReadFile(filepath.Join(dir, "Local State")) //nolint:gosec // the test's own profile
	if err != nil {
		t.Fatal(err)
	}
	var ls any
	if err := json.Unmarshal(b, &ls); err != nil {
		t.Fatal(err)
	}
	var keys []string
	keyTree("", ls, &keys)
	t.Logf("Local State (%d bytes):\n%s", len(b), strings.Join(keys, "\n"))
}
