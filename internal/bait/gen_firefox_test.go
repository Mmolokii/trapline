package bait

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// firefoxProfile writes one generated decoy to a temporary directory and
// returns it, with its files, and the profile's folder as profiles.ini and
// installs.ini name it.
func firefoxProfile(t *testing.T) (root, profile string, files map[string]File) {
	t.Helper()
	list, err := GenerateFirefoxProfile(NewRand(), testNow)
	if err != nil {
		t.Fatal(err)
	}
	root, files = t.TempDir(), byPath(t, list)
	for p, f := range files {
		p = filepath.Join(root, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, f.Content, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// As Firefox 162 wrote them, but for the folder's name.
	m := regexp.MustCompile(`^\[General\]\nStartWithLastProfile=1\nVersion=2\n\n\[Profile0\]\nName=default-release\nIsRelative=1\nPath=(Profiles/[a-z0-9]{8}\.default-release)\n\n\[Install2656FF1E876E9973\]\nDefault=(.*)\nLocked=1\n\n$`).FindSubmatch(files["profiles.ini"].Content)
	if m == nil || string(m[1]) != string(m[2]) {
		t.Fatalf("profiles.ini: %s", files["profiles.ini"].Content)
	}
	profile = string(m[1])
	if got := string(files["installs.ini"].Content); got != "[2656FF1E876E9973]\nDefault="+profile+"\nLocked=1\n\n" {
		t.Errorf("installs.ini: %s", got)
	}
	return root, profile, files
}

func TestFirefoxDatabasesMatchFirefox(t *testing.T) {
	b, err := os.ReadFile("../../testdata/firefox/firefox-162.0.json")
	if err != nil {
		t.Fatal(err)
	}
	var ref chromeReference
	if err := json.Unmarshal(b, &ref); err != nil {
		t.Fatal(err)
	}
	root, profile, files := firefoxProfile(t)
	for _, name := range []string{"key4.db", "cookies.sqlite"} {
		got := inspectDB(t, filepath.Join(root, profile, name))
		if d := sameAsChrome(got, ref.Databases[name]); len(d) > 0 {
			t.Errorf("%s differs from Firefox's in: %v", name, d)
		}
		if name == "key4.db" && (got.PageCount != 9 || got.Rows["metaData"] != 2 || got.Rows["nssPrivate"] != 1) {
			t.Errorf("key4.db has %d pages and rows %v", got.PageCount, got.Rows)
		}
	}
	if n := len(files[profile+"/cookies.sqlite"].Content); n != 512<<10 {
		t.Errorf("cookies.sqlite has %d bytes", n)
	}
}

func TestFirefoxFiles(t *testing.T) {
	for range 20 {
		_, profile, files := firefoxProfile(t)
		want := map[string]os.FileMode{"profiles.ini": 0o644, "installs.ini": 0o644, profile + "/key4.db": 0o600, profile + "/logins.json": 0o644, profile + "/cookies.sqlite": 0o644}
		if len(files) != len(want) {
			t.Errorf("%d files", len(files))
		}
		for p, mode := range want {
			if files[p].Mode != mode {
				t.Errorf("%s has mode %o", p, files[p].Mode)
			}
		}
		at := func(name string) time.Time { return files[path.Join(profile, name)].ModTime }
		if made := files["profiles.ini"].ModTime; !made.Before(at("key4.db")) || !at("key4.db").Before(at("logins.json")) || at("logins.json").After(at("cookies.sqlite").Add(time.Second)) {
			t.Errorf("made %v, key %v, logins %v, cookies %v", made, at("key4.db"), at("logins.json"), at("cookies.sqlite"))
		}
	}
}

// DER as Firefox 162 wrote it, with its random bytes as "..": PBES2 or
// PBMAC1, PBKDF2 with HMAC-SHA256, and AES-256-CBC. It had no primary
// password, so one round; with one it's 10,000, and each length is one more.
const (
	derKDF   = `304206092a864886f70d01050c30350420(..){32}02022710020120300a06082a864886f70d0209`
	derPBES2 = `306e06092a864886f70d01050d3061` + derKDF + `301b060960864801650304012a040e(..){14}`
	derMAC   = `305d06092a864886f70d01050e3050` + derKDF + `300a06082a864886f70d0209`
	derKeyID = `f8000000000000000000000000000001`
)

func TestFirefoxKeys(t *testing.T) {
	root, profile, _ := firefoxProfile(t)
	db := openRO(t, filepath.Join(root, profile, "key4.db"))
	matches := func(what, query, want string) {
		t.Helper()
		var b []byte
		if err := db.QueryRowContext(t.Context(), query).Scan(&b); err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		if !regexp.MustCompile("^" + want + "$").MatchString(hex.EncodeToString(b)) {
			t.Errorf("%s: %x", what, b)
		}
	}
	matches("salt", "SELECT item1 FROM metaData WHERE id = 'password'", `(..){20}`)
	matches("password check", "SELECT item2 FROM metaData WHERE id = 'password'", `308182`+derPBES2+`0410(..){16}`)
	matches("key", "SELECT a11 FROM nssPrivate", `3081a2`+derPBES2+`0430(..){48}`)
	matches("key's ID", "SELECT a102 FROM nssPrivate", derKeyID)
	matches("class", "SELECT a0 FROM nssPrivate", `00000004`)
	matches("type", "SELECT a100 FROM nssPrivate", `0000001f`)
	matches("signature", "SELECT item1 FROM metaData WHERE id = (SELECT printf('sig_key_%08x_00000011', id) FROM nssPrivate)", `308181`+derMAC+`0420(..){32}`)
	var other int
	if err := db.QueryRowContext(t.Context(), `SELECT count(*) FROM nssPrivate WHERE a1=x'01' AND a2=x'01' AND a3=x'a5005a' AND a103=x'00' AND a104=x'01' AND a105=x'01' AND a106=x'01' AND a107=x'01' AND a108=x'01' AND a10a=x'00' AND a110=x'a5005a' AND a111=x'a5005a' AND a161=x'00000020' AND a162=x'01' AND a163=x'00' AND a164=x'00' AND a165=x'01' AND a170=x'01'`).Scan(&other); err != nil || other != 1 {
		t.Errorf("the key's other attributes differ (%v)", err)
	}
}

func TestFirefoxLogins(t *testing.T) {
	secret := regexp.MustCompile(`^30(..)0410` + derKeyID + `301d060960864801650304012a0410(..){16}04(..)((?:..)+)$`)
	order := regexp.MustCompile(`^\{"nextId":\d+,"logins":\[\{"id":1,"hostname":"[^"]+","httpRealm":null,"formSubmitURL":"[^"]+","usernameField":"[^"]+","passwordField":"[^"]+","encryptedUsername":"[^"]+","encryptedPassword":"[^"]+","guid":"\{[0-9a-f-]{36}\}","encType":1,"timeCreated":\d+,"timeLastUsed":\d+,"timePasswordChanged":\d+,"timesUsed":\d+,"timeLastBreachAlertDismissed":0,"syncCounter":1,"everSynced":false,"encryptedUnknownFields":"[^"]+"\}.*\],"potentiallyVulnerablePasswords":\[\],"version":3\}$`)
	origin := regexp.MustCompile(`^https://[a-z.]+$`)
	for range 20 {
		_, profile, files := firefoxProfile(t)
		f := files[profile+"/logins.json"]
		if !order.Match(f.Content) {
			t.Fatalf("logins.json: %s", f.Content)
		}
		var store struct {
			NextID int
			Logins []firefoxLogin
		}
		if err := json.Unmarshal(f.Content, &store); err != nil {
			t.Fatal(err)
		}
		if n := len(store.Logins); n < 4 || store.NextID != n+1 {
			t.Errorf("%d logins, next ID %d", n, store.NextID)
		}
		last := files["profiles.ini"].ModTime.UnixMilli()
		for i, l := range store.Logins {
			if l.ID != i+1 || l.TimeCreated < last || l.TimeLastUsed < l.TimeCreated || l.TimeLastUsed > f.ModTime.UnixMilli() {
				t.Errorf("login %d: made %d after %d, used %d, file written %d", l.ID, l.TimeCreated, last, l.TimeLastUsed, f.ModTime.UnixMilli())
			}
			last = l.TimeCreated
			if !origin.MatchString(l.Hostname) || !origin.MatchString(l.FormSubmitURL) {
				t.Errorf("origins %q and %q", l.Hostname, l.FormSubmitURL)
			}
			for _, s := range []string{l.EncryptedUsername, l.EncryptedPassword, l.EncryptedUnknownFields} {
				b, err := base64.StdEncoding.DecodeString(s)
				if err != nil {
					t.Fatal(err)
				}
				m := secret.FindStringSubmatch(hex.EncodeToString(b))
				if m == nil {
					t.Fatalf("secret %x", b)
				}
				if n := len(m[4]) / 2; n%16 != 0 || m[1] != hex.EncodeToString([]byte{byte(len(b) - 2)}) || m[3] != hex.EncodeToString([]byte{byte(n)}) {
					t.Errorf("lengths in %x", b)
				}
			}
		}
	}
}

func TestFirefoxCookies(t *testing.T) {
	root, profile, files := firefoxProfile(t)
	made, used := files["profiles.ini"].ModTime, files[profile+"/cookies.sqlite"].ModTime
	rows, err := openRO(t, filepath.Join(root, profile, "cookies.sqlite")).QueryContext(t.Context(), "SELECT name, value, host, expiry, lastAccessed, creationTime, updateTime, sameSite, schemeMap FROM moz_cookies")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	n := 0
	for rows.Next() {
		n++
		var name, value, host string
		var expiry, accessed, created, updated, sameSite, scheme int64
		if err := rows.Scan(&name, &value, &host, &expiry, &accessed, &created, &updated, &sameSite, &scheme); err != nil {
			t.Fatal(err)
		}
		if value == "" || strings.ContainsAny(value, " ;,\"") || !strings.Contains(host, ".") {
			t.Errorf("%s at %s is %q", name, host, value)
		}
		// Firefox keeps expiry in ms and the rest in µs.
		c := time.UnixMicro(created)
		if c.Before(made.Add(-time.Second)) || accessed < created || time.UnixMicro(accessed).After(used) || updated < created || updated > created+1000 {
			t.Errorf("%s: made %v, used %v", name, c, time.UnixMicro(accessed))
		}
		if d := time.UnixMilli(expiry).Sub(c); d < 29*24*time.Hour || d > 400*24*time.Hour {
			t.Errorf("%s lasts %v", name, d)
		}
		if scheme != 2 || (sameSite != 256 && sameSite != 0 && sameSite != 1) {
			t.Errorf("%s: scheme %d, sameSite %d", name, scheme, sameSite)
		}
	}
	if err := rows.Err(); err != nil || n < 5 {
		t.Errorf("%d cookies, %v", n, err)
	}
}
