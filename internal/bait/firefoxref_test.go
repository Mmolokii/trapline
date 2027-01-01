//go:build firefoxref

package bait

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The Firefox reference test runs a real Firefox that has never been started
// on this machine, saves a made-up login and a cookie, and records what it
// writes. It runs on GitHub's macOS runners (browser-reference.yml) and
// refuses to start where Firefox already has data, so it never sees anyone's
// real profile.

// marionette is Firefox's remote control: "length:[type, id, command, args]".
type marionette struct {
	c  net.Conn
	r  *bufio.Reader
	id int
}

func (m *marionette) read(t *testing.T) []any {
	t.Helper()
	n, err := m.r.ReadString(':')
	if err != nil {
		t.Fatal(err)
	}
	size, err := strconv.Atoi(strings.TrimSuffix(n, ":"))
	if err != nil {
		t.Fatal(err)
	}
	b := make([]byte, size)
	if _, err := io.ReadFull(m.r, b); err != nil {
		t.Fatal(err)
	}
	var v []any
	_ = json.Unmarshal(b, &v) // the greeting is an object, not a list
	return v
}

func (m *marionette) do(t *testing.T, command string, args map[string]any) any {
	t.Helper()
	m.id++
	b, err := json.Marshal([]any{0, m.id, command, args})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fmt.Fprintf(m.c, "%d:%s", len(b), b); err != nil {
		t.Fatal(err)
	}
	v := m.read(t)
	if len(v) != 4 || v[2] != nil {
		t.Fatalf("%s: %v", command, v)
	}
	return v[3]
}

func TestFirefoxReference(t *testing.T) {
	bin := os.Getenv("TRAPLINE_FIREFOX")
	if bin == "" {
		bin = "/Applications/Firefox.app/Contents/MacOS/firefox"
	}
	if _, err := os.Stat(bin); err != nil {
		t.Skip("no Firefox; set TRAPLINE_FIREFOX")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(home, "Library", "Application Support", "Firefox")
	if _, err := os.Lstat(root); !os.IsNotExist(err) {
		t.Skipf("%s exists: this only runs where Firefox has never been started (%v)", root, err)
	}
	if v, err := exec.Command(bin, "--version").Output(); err == nil { //nolint:gosec // the test's own browser
		t.Logf("browser: %s", strings.TrimSpace(string(v)))
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "ref", Value: "1", MaxAge: 86400, Path: "/"})
		_, _ = fmt.Fprint(w, "<html><body>ok</body></html>")
	}))
	defer srv.Close()

	cmd := exec.Command(bin, "--headless", "--marionette") //nolint:gosec // as above
	// Lets the test use the login manager.
	cmd.Env = append(os.Environ(), "MOZ_REMOTE_ALLOW_SYSTEM_ACCESS=1")
	cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	defer func() { _ = cmd.Process.Kill() }()
	var c net.Conn
	for range 120 {
		if c, err = net.Dial("tcp", "127.0.0.1:2828"); err == nil {
			break
		}
		time.Sleep(500 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	_ = c.SetDeadline(time.Now().Add(2 * time.Minute))
	m := &marionette{c: c, r: bufio.NewReader(c)}
	m.read(t)
	m.do(t, "WebDriver:NewSession", map[string]any{})
	m.do(t, "WebDriver:Navigate", map[string]any{"url": srv.URL})
	m.do(t, "Marionette:SetContext", map[string]any{"value": "chrome"})
	t.Logf("login: %v", m.do(t, "WebDriver:ExecuteAsyncScript", map[string]any{"args": []any{}, "script": `
		const done = arguments[arguments.length - 1];
		const info = Cc["@mozilla.org/login-manager/loginInfo;1"].createInstance(Ci.nsILoginInfo);
		info.init("https://example.com", "https://example.com", null, "someone@example.com", "not-a-secret", "email", "password");
		Services.logins.addLoginAsync(info).then(() => done("saved"), e => done("failed: " + e));`}))
	time.Sleep(3 * time.Second) // logins.json is written after a delay
	m.do(t, "Marionette:Quit", map[string]any{"flags": []string{"eAttemptQuit"}})
	select {
	case err := <-exited:
		t.Logf("exit: %v", err)
	case <-time.After(time.Minute):
		t.Fatal("Firefox didn't quit")
	}

	for _, name := range []string{"profiles.ini", "installs.ini"} {
		b, err := os.ReadFile(filepath.Join(root, name)) //nolint:gosec // the test's own profile
		t.Logf("%s (%v):\n%s", name, err, b)
	}
	gen, decoy, _ := firefoxProfile(t)
	profiles, _ := filepath.Glob(filepath.Join(root, "Profiles", "*"))
	for _, p := range profiles {
		b, err := os.ReadFile(filepath.Join(p, "times.json")) //nolint:gosec // as above
		t.Logf("%s/times.json (%v): %q", filepath.Base(p), err, b)
	}
	t.Logf("profiles: %q\n%s", profiles, strings.Join(describeDirs(t, root), "\n"))
	for _, p := range profiles {
		b, err := os.ReadFile(filepath.Join(p, "logins.json")) //nolint:gosec // as above
		if err != nil {
			continue
		}
		t.Logf("profile %s\nlogins.json:\n%s", p, b)
		for _, name := range []string{"key4.db", "cookies.sqlite"} {
			info := inspectDB(t, filepath.Join(p, name))
			b, _ := json.MarshalIndent(info, "", "  ")
			t.Logf("%s:\n%s", name, b)
			// A failure here means Firefox changed: record a new reference and
			// update gen_firefox_schema.go.
			if d := sameAsChrome(inspectDB(t, filepath.Join(gen, decoy, name)), info); len(d) > 0 {
				t.Errorf("decoy %s differs from this Firefox's in: %v", name, d)
			}
		}
		logCells(t, filepath.Join(p, "key4.db"), "SELECT * FROM metaData")
		logCells(t, filepath.Join(p, "key4.db"), "SELECT * FROM nssPrivate")
		logCells(t, filepath.Join(p, "cookies.sqlite"), "SELECT * FROM moz_cookies")
	}
}

func describeDirs(t *testing.T, root string) []string {
	t.Helper()
	var out []string
	err := filepath.Walk(root, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		if strings.Count(rel, "/") > 2 {
			return nil
		}
		out = append(out, fmt.Sprintf("%v %8d %s", info.Mode(), info.Size(), rel))
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// logCells logs rows with their SQLite types, and bytes in hex.
func logCells(t *testing.T, path, query string) {
	t.Helper()
	db := openRO(t, path)
	rows, err := db.QueryContext(t.Context(), query)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	cols, _ := rows.Columns()
	for rows.Next() {
		vals, ptrs := make([]any, len(cols)), make([]any, len(cols))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		if err := rows.Scan(ptrs...); err != nil {
			t.Fatal(err)
		}
		var cells []string
		for i, v := range vals {
			switch x := v.(type) {
			case nil:
			case []byte:
				cells = append(cells, fmt.Sprintf("%s=x'%x'", cols[i], x))
			default:
				cells = append(cells, fmt.Sprintf("%s=%T %v", cols[i], v, v))
			}
		}
		t.Logf("%s: %s", query, strings.Join(cells, " | "))
	}
}
