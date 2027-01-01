package bait

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

// chromeReference is a profile recorded from a real Chrome by
// browser-reference.yml (see chromeref_test.go).
type chromeReference struct {
	Browser   string            `json:"browser"`
	Databases map[string]dbInfo `json:"databases"`
}

func loadChromeReference(t *testing.T) chromeReference {
	t.Helper()
	b, err := os.ReadFile("../../testdata/chromium/chrome-159.0.8154.59.json")
	if err != nil {
		t.Fatal(err)
	}
	var ref chromeReference
	if err := json.Unmarshal(b, &ref); err != nil {
		t.Fatal(err)
	}
	return ref
}

// generatedProfile writes one generated profile to a temporary directory.
func generatedProfile(t *testing.T) (string, map[string]File) {
	t.Helper()
	files, err := GenerateChromiumProfile(NewRand(), testNow)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	byPath := map[string]File{}
	for _, f := range files {
		byPath[f.Path] = f
		p := filepath.Join(dir, filepath.FromSlash(f.Path))
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, f.Content, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir, byPath
}

// sameAsChrome reports how a generated database differs from Chrome's in
// what's visible without decrypting: header, schema, creation order, meta.
// Page and row counts are expected to differ (the decoy has rows).
func sameAsChrome(got, want dbInfo) []string {
	var diffs []string
	check := func(name string, g, w any) {
		if !reflect.DeepEqual(g, w) {
			diffs = append(diffs, name)
		}
	}
	check("page size", got.PageSize, want.PageSize)
	check("write version", got.WriteVersion, want.WriteVersion)
	check("read version", got.ReadVersion, want.ReadVersion)
	check("reserved bytes", got.Reserved, want.Reserved)
	check("auto-vacuum", got.AutoVacuum, want.AutoVacuum)
	check("encoding", got.Encoding, want.Encoding)
	check("user_version", got.UserVersion, want.UserVersion)
	check("application_id", got.AppID, want.AppID)
	check("SQLite version stamp", got.SQLite, want.SQLite)
	check("schema", got.Schema, want.Schema)
	check("creation order", got.Created, want.Created)
	check("meta", got.Meta, want.Meta)
	check("freelist", got.FreePages, uint32(0))
	if got.Integrity != "ok" {
		diffs = append(diffs, "integrity: "+got.Integrity)
	}
	return diffs
}

func TestChromiumDatabasesMatchChrome(t *testing.T) {
	ref := loadChromeReference(t)
	dir, files := generatedProfile(t)
	for name, want := range ref.Databases {
		if want.Reserved != 0 {
			t.Fatalf("reference %s reserves %d bytes: ADR 0012's assumption is wrong", name, want.Reserved)
		}
		f, ok := files["Default/"+name]
		if !ok {
			t.Errorf("no Default/%s", name)
			continue
		}
		if f.Mode != 0o600 {
			t.Errorf("%s: mode %v, Chrome writes 0600", name, f.Mode)
		}
		got := inspectDB(t, filepath.Join(dir, "Default", name))
		if d := sameAsChrome(got, want); len(d) > 0 {
			t.Errorf("%s differs from %s in: %v\ngot  %+v\nwant %+v", name, ref.Browser, d, got, want)
		}
	}
}

func TestSameAsChromeCatchesDifferences(t *testing.T) {
	ref := loadChromeReference(t).Databases["Login Data"]
	ref.Integrity = "ok"
	if d := sameAsChrome(ref, ref); len(d) > 0 {
		t.Fatalf("reference differs from itself: %v", d)
	}
	for name, mutate := range map[string]func(*dbInfo){
		"page size": func(i *dbInfo) { i.PageSize = 4096 },
		"reserved":  func(i *dbInfo) { i.Reserved = 12 },
		"schema":    func(i *dbInfo) { i.Schema = i.Schema[1:] },
		"order":     func(i *dbInfo) { i.Created[1], i.Created[2] = i.Created[2], i.Created[1] },
		"meta":      func(i *dbInfo) { i.Meta = map[string]string{"version": "42"} },
		"stamp":     func(i *dbInfo) { i.SQLite = 3053000 },
	} {
		got := ref
		got.Created = append([]string{}, ref.Created...)
		mutate(&got)
		if d := sameAsChrome(got, ref); len(d) == 0 {
			t.Errorf("%s: difference not reported", name)
		}
	}
}

func openRO(t *testing.T, path string) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite3", "file:"+path+"?mode=ro&immutable=1")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

// checkEncrypted checks a Chrome macOS secret: "v11" and whole AES blocks.
func checkEncrypted(t *testing.T, what string, b []byte, minLen int) {
	t.Helper()
	if !bytes.HasPrefix(b, []byte("v11")) {
		t.Errorf("%s: prefix %q, want v11", what, b[:min(3, len(b))])
		return
	}
	if n := len(b) - 3; n < minLen || n%16 != 0 {
		t.Errorf("%s: %d bytes of ciphertext isn't whole AES blocks of at least %d", what, n, minLen)
	}
}

func TestChromiumLoginsAndCookies(t *testing.T) {
	dir, files := generatedProfile(t)
	mtime := func(name string) int64 { return chromeTime(files["Default/"+name].ModTime) }
	oldest := chromeTime(testNow.Add(-MaxAge - 366*24*time.Hour))

	logins := openRO(t, filepath.Join(dir, "Default", "Login Data"))
	rows, err := logins.QueryContext(t.Context(), "SELECT origin_url, signon_realm, username_value, password_value, blacklisted_by_user, date_created, date_last_used FROM logins")
	if err != nil {
		t.Fatal(err)
	}
	saved := 0
	for rows.Next() {
		var origin, realm, user string
		var pw []byte
		var never, created, used int64
		if err := rows.Scan(&origin, &realm, &user, &pw, &never, &created, &used); err != nil {
			t.Fatal(err)
		}
		if created < oldest || created > mtime("Login Data") {
			t.Errorf("%s: date_created %d is outside the profile's life", realm, created)
		}
		if never == 1 {
			if user != "" || len(pw) != 0 {
				t.Errorf("%s: a never-save entry has credentials", realm)
			}
			continue
		}
		saved++
		if user == "" {
			t.Errorf("%s: no username", realm)
		}
		checkEncrypted(t, realm+" password", pw, 16)
		if used < created || used > mtime("Login Data") {
			t.Errorf("%s: last used %d before created %d or after the file", realm, used, created)
		}
	}
	_ = rows.Close()
	if saved < 4 {
		t.Errorf("%d saved logins, want at least 4", saved)
	}

	cookies := openRO(t, filepath.Join(dir, "Default", "Cookies"))
	crows, err := cookies.QueryContext(t.Context(), "SELECT host_key, name, value, encrypted_value, creation_utc, expires_utc, last_access_utc FROM cookies")
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for crows.Next() {
		var host, name, value string
		var enc []byte
		var created, expires, accessed int64
		if err := crows.Scan(&host, &name, &value, &enc, &created, &expires, &accessed); err != nil {
			t.Fatal(err)
		}
		n++
		if value != "" {
			t.Errorf("%s %s: plaintext value alongside encrypted_value (Chrome rejects both)", host, name)
		}
		checkEncrypted(t, host+" "+name, enc, 48) // SHA-256 of the host and at least one block of value
		if created < oldest || accessed < created || accessed > mtime("Cookies") {
			t.Errorf("%s %s: times out of order", host, name)
		}
		if expires-created > 400*24*3600*1_000_000 {
			t.Errorf("%s %s: expiry beyond Chrome's 400-day cap", host, name)
		}
	}
	_ = crows.Close()
	if n < 5 {
		t.Errorf("%d cookies, want at least 5", n)
	}
}

func TestChromiumWebDataKeywords(t *testing.T) {
	dir, _ := generatedProfile(t)
	db := openRO(t, filepath.Join(dir, "Default", "Web Data"))
	rows, err := db.QueryContext(t.Context(), "SELECT keyword, date_created, starter_pack_id, url_hash FROM keywords ORDER BY id")
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for rows.Next() {
		var kw string
		var created, starter int64
		var hash []byte
		if err := rows.Scan(&kw, &created, &starter, &hash); err != nil {
			t.Fatal(err)
		}
		n++
		if (starter != 0) != (created != 0) {
			t.Errorf("%s: starter pack %d, date_created %d", kw, starter, created)
		}
		checkEncrypted(t, kw+" url_hash", hash, 48)
	}
	_ = rows.Close()
	if n != 11 {
		t.Errorf("%d keywords, Chrome writes 11", n)
	}
}

func TestChromiumLocalState(t *testing.T) {
	_, files := generatedProfile(t)
	f, ok := files["Local State"]
	if !ok || f.Mode != 0o600 {
		t.Fatalf("Local State: %v, mode %v", ok, f.Mode)
	}
	if bytes.ContainsAny(f.Content, "\n\t") {
		t.Error("Local State isn't compact JSON, as Chrome writes it")
	}
	var ls struct {
		Profile struct {
			InfoCache map[string]struct {
				Name               string `json:"name"`
				IsUsingDefaultName bool   `json:"is_using_default_name"`
			} `json:"info_cache"`
			ProfilesOrder []string `json:"profiles_order"`
		} `json:"profile"`
	}
	dec := json.NewDecoder(bytes.NewReader(f.Content))
	if err := dec.Decode(&ls); err != nil {
		t.Fatal(err)
	}
	d, ok := ls.Profile.InfoCache["Default"]
	if !ok || d.Name == "" || len(ls.Profile.ProfilesOrder) != 1 || ls.Profile.ProfilesOrder[0] != "Default" {
		t.Errorf("profile: %+v", ls.Profile)
	}
	if d.IsUsingDefaultName != (d.Name == "Person 1") {
		t.Errorf("name %q with is_using_default_name %v", d.Name, d.IsUsingDefaultName)
	}
}

func TestChromiumProfileFiles(t *testing.T) {
	_, files := generatedProfile(t)
	want := []string{"Local State", "Default/Login Data", "Default/Cookies", "Default/Web Data", metaMaskDir + "/CURRENT"}
	if len(files) != len(want)+2 { // and the LevelDB's manifest and log, which have numbers
		t.Errorf("%d files, want %d", len(files), len(want)+2)
	}
	for _, p := range want {
		if _, ok := files[p]; !ok {
			t.Errorf("missing %s", p)
		}
	}
}
