package bait

import (
	"context"
	"database/sql"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"net/url"
	"strings"
	"time"
)

// Firefox profile decoy (#165), laid out as Firefox 162 writes it. Every key
// and ciphertext is random, so Firefox's tools, and stealers, take it for a
// profile with a primary password they don't know.

var (
	oidPBES2      = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 13}
	oidPBMAC1     = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 14}
	oidPBKDF2     = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 12}
	oidHMACSHA256 = asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 9}
	oidAES256CBC  = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 42}
)

// algorithm is an AlgorithmIdentifier. NSS leaves out absent parameters.
type algorithm struct {
	ID     asn1.ObjectIdentifier
	Params asn1.RawValue `asn1:"optional"`
}

func der(v any) []byte {
	b, err := asn1.Marshal(v)
	if err != nil {
		panic(err) // only fixed types reach it
	}
	return b
}

func params(v any) asn1.RawValue { return asn1.RawValue{FullBytes: der(v)} }

// nssValue is a value protected with a key made from the primary password
// (sftkpwd.c): scheme is PBES2 or PBMAC1, and with is its cipher or MAC.
func nssValue(r *rand.Rand, scheme asn1.ObjectIdentifier, with algorithm, n int) []byte {
	kdf := algorithm{oidPBKDF2, params(struct {
		Salt               []byte
		Iterations, KeyLen int
		PRF                algorithm
	}{randBytes(r, 32), 10000, 32, algorithm{ID: oidHMACSHA256}})}
	return der(struct {
		Algorithm algorithm
		Value     []byte
	}{algorithm{scheme, params([]algorithm{kdf, with})}, randBytes(r, n)})
}

func nssEncrypted(r *rand.Rand, n int) []byte {
	// The IV is 14 bytes: NSS counts the two before them as part of it.
	return nssValue(r, oidPBES2, algorithm{oidAES256CBC, params(randBytes(r, 14))}, n)
}

// firefoxKeyID names the key that logins are encrypted with. It's the same in
// every profile.
var firefoxKeyID = []byte{0xf8, 15: 1}

// firefoxDB is buildDB, with the SQLite version Firefox writes.
func firefoxDB(schema []string, fill func(*sql.Tx) error) ([]byte, error) {
	b, err := buildDB(32768, schema, fill)
	if err == nil {
		binary.BigEndian.PutUint32(b[96:], firefoxSQLite)
	}
	return b, err
}

func firefoxKeys(r *rand.Rand) ([]byte, error) {
	return firefoxDB(firefoxKeySchema, func(tx *sql.Tx) error {
		ctx := context.Background()
		id := 1<<28 + r.Int64N(1<<29)
		// CK_ULONG attributes are 4 bytes, and a5005a stands for an empty one.
		empty, yes, no := []byte{0xa5, 0, 0x5a}, []byte{1}, []byte{0}
		if _, err := tx.ExecContext(ctx, `INSERT INTO nssPrivate (id, a0, a1, a2, a3, a11, a100, a102, a103, a104, a105, a106, a107, a108, a10a, a110, a111, a161, a162, a163, a164, a165, a170) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			id, []byte{0, 0, 0, 4}, yes, yes, empty, nssEncrypted(r, 48), []byte{0, 0, 0, 0x1f}, firefoxKeyID,
			no, yes, yes, yes, yes, yes, no, empty, empty, []byte{0, 0, 0, 0x20}, yes, no, no, yes, yes); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "INSERT INTO metaData (id, item1, item2) VALUES ('password', ?, ?)", randBytes(r, 20), nssEncrypted(r, 16)); err != nil {
			return err
		}
		mac := nssValue(r, oidPBMAC1, algorithm{ID: oidHMACSHA256}, 32)
		_, err := tx.ExecContext(ctx, "INSERT INTO metaData (id, item1) VALUES (?, ?)", fmt.Sprintf("sig_key_%08x_00000011", id), mac)
		return err
	})
}

// firefoxSecret is what logins.json holds for a secret of n bytes.
func firefoxSecret(r *rand.Rand, n int) string {
	return base64.StdEncoding.EncodeToString(der(struct {
		Key    []byte
		Cipher algorithm
		Value  []byte
	}{firefoxKeyID, algorithm{oidAES256CBC, params(randBytes(r, 16))}, randBytes(r, (n/16+1)*16)}))
}

// firefoxLogin has logins.json's fields, in its order.
type firefoxLogin struct {
	ID                           int     `json:"id"`
	Hostname                     string  `json:"hostname"`
	HTTPRealm                    *string `json:"httpRealm"`
	FormSubmitURL                string  `json:"formSubmitURL"`
	UsernameField                string  `json:"usernameField"`
	PasswordField                string  `json:"passwordField"`
	EncryptedUsername            string  `json:"encryptedUsername"`
	EncryptedPassword            string  `json:"encryptedPassword"`
	GUID                         string  `json:"guid"`
	EncType                      int     `json:"encType"`
	TimeCreated                  int64   `json:"timeCreated"`
	TimeLastUsed                 int64   `json:"timeLastUsed"`
	TimePasswordChanged          int64   `json:"timePasswordChanged"`
	TimesUsed                    int     `json:"timesUsed"`
	TimeLastBreachAlertDismissed int64   `json:"timeLastBreachAlertDismissed"`
	SyncCounter                  int     `json:"syncCounter"`
	EverSynced                   bool    `json:"everSynced"`
	EncryptedUnknownFields       string  `json:"encryptedUnknownFields"`
}

func firefoxLogins(r *rand.Rand, id identity, from, to time.Time) ([]byte, error) {
	sites := append([]site{}, loginSites...)
	r.Shuffle(len(sites), func(i, j int) { sites[i], sites[j] = sites[j], sites[i] })
	store := struct {
		NextID     int            `json:"nextId"`
		Logins     []firefoxLogin `json:"logins"`
		Vulnerable []string       `json:"potentiallyVulnerablePasswords"`
		Version    int            `json:"version"`
	}{NextID: 1, Vulnerable: []string{}, Version: 3}
	at := from
	for _, s := range sites[:4+r.IntN(9)] {
		at = between(r, at, to) // IDs count up over time
		user := id.handle
		if s.email {
			user = id.email
		}
		origin := strings.TrimSuffix(s.realm, "/")
		submit := origin
		if u, err := url.Parse(s.action); err == nil && u.Host != "" {
			submit = u.Scheme + "://" + u.Host
		}
		made := at.UnixMilli()
		store.Logins = append(store.Logins, firefoxLogin{
			ID: store.NextID, Hostname: origin, FormSubmitURL: submit, UsernameField: s.userEl, PasswordField: s.passEl,
			EncryptedUsername: firefoxSecret(r, len(user)), EncryptedPassword: firefoxSecret(r, 8+r.IntN(17)),
			GUID: "{" + uuid(r) + "}", EncType: 1,
			TimeCreated: made, TimeLastUsed: between(r, at, to).UnixMilli(), TimePasswordChanged: made,
			TimesUsed: 1 + r.IntN(40), SyncCounter: 1, EncryptedUnknownFields: firefoxSecret(r, 4),
		})
		store.NextID++
	}
	return json.Marshal(store)
}

// firefoxCookie is a made-up value: Firefox doesn't encrypt cookies.
func firefoxCookie(r *rand.Rand, id identity, name string, at time.Time) string {
	switch name {
	case "logged_in":
		return "yes"
	case "dotcom_user":
		return id.handle
	case "locale":
		return "en-US"
	case "LANG":
		return "en_US%3BUS"
	case "_octo":
		return fmt.Sprintf("GH1.1.%d.%d", 100_000_000+r.IntN(2_000_000_000), at.Unix())
	case "MUID":
		return strings.ToUpper(hex.EncodeToString(randBytes(r, 16)))
	}
	return base64.RawURLEncoding.EncodeToString(randBytes(r, 16+r.IntN(80)))
}

func firefoxCookies(r *rand.Rand, id identity, from, to time.Time) ([]byte, error) {
	b, err := firefoxDB(firefoxCookiesSchema, func(tx *sql.Tx) error {
		sites := append([]cookieSite{}, cookieSites...)
		r.Shuffle(len(sites), func(i, j int) { sites[i], sites[j] = sites[j], sites[i] })
		for _, s := range sites[:5+r.IntN(len(sites)-4)] {
			for _, name := range s.names {
				if r.IntN(4) == 0 {
					continue
				}
				created := between(r, from, to)
				accessed := between(r, created, to)
				expires := created.Add(time.Duration(30+r.IntN(370)) * 24 * time.Hour)
				// 256: the site didn't say. 2: set over HTTPS.
				if _, err := tx.ExecContext(context.Background(), `INSERT INTO moz_cookies (originAttributes, name, value, host, path, expiry, lastAccessed, creationTime, isSecure, isHttpOnly, inBrowserElement, sameSite, schemeMap, isPartitionedAttributeSet, updateTime) VALUES ('', ?, ?, ?, '/', ?, ?, ?, 1, ?, 0, ?, 2, 0, ?)`,
					name, firefoxCookie(r, id, name, created), s.host, expires.UnixMilli(), accessed.UnixMicro(), created.UnixMicro(),
					r.IntN(2), pick(r, []int{256, 256, 0, 1}), created.UnixMicro()+r.Int64N(900)); err != nil {
					return err
				}
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	b[18], b[19] = 2, 2 // write-ahead logging
	// Firefox grows the file in steps of 512 KB.
	const step = 512 << 10
	return append(b, make([]byte, (step-len(b)%step)%step)...), nil
}

// GenerateFirefoxProfile produces Firefox's data folder with one profile: its
// saved logins, the database with their key, and its cookies.
//
// Known gaps: the profile's other files are missing. That includes
// times.json, which Firefox makes executable, and the second, unused profile
// that holds nothing else. Older versions of Firefox wrote other layouts than
// this, whatever the files' dates.
func GenerateFirefoxProfile(r *rand.Rand, now time.Time) ([]File, error) {
	used := Backdate(r, now, MinAge, MaxAge-30*24*time.Hour)
	created := between(r, now.Add(-MaxAge+time.Hour), used.Add(-24*time.Hour))
	firstLogin := between(r, created.Add(time.Hour), used.Add(-12*time.Hour))
	lastLogin := between(r, firstLogin.Add(time.Hour), used)
	id := newIdentity(r)

	const letters = "abcdefghijklmnopqrstuvwxyz0123456789"
	name := make([]byte, 8)
	for i := range name {
		name[i] = letters[r.IntN(len(letters))]
	}
	dir := "Profiles/" + string(name) + ".default-release"
	// A hash of /Applications/Firefox.app's path, so the same on every Mac.
	const install = "2656FF1E876E9973"

	logins, err := firefoxLogins(r, id, firstLogin, lastLogin)
	if err != nil {
		return nil, err
	}
	keys, err := firefoxKeys(r)
	if err != nil {
		return nil, fmt.Errorf("key4.db: %w", err)
	}
	jar, err := firefoxCookies(r, id, created, used)
	if err != nil {
		return nil, fmt.Errorf("cookies.sqlite: %w", err)
	}
	soon := func(t time.Time) time.Time { return t.Add(time.Duration(1 + r.Int64N(int64(time.Second)))) }
	return []File{
		{Path: "profiles.ini", Content: fmt.Appendf(nil, "[General]\nStartWithLastProfile=1\nVersion=2\n\n[Profile0]\nName=default-release\nIsRelative=1\nPath=%s\n\n[Install%s]\nDefault=%s\nLocked=1\n\n", dir, install, dir), Mode: 0o644, ModTime: soon(created)},
		{Path: "installs.ini", Content: fmt.Appendf(nil, "[%s]\nDefault=%s\nLocked=1\n\n", install, dir), Mode: 0o644, ModTime: soon(created)},
		{Path: dir + "/key4.db", Content: keys, Mode: 0o600, ModTime: soon(firstLogin)},
		{Path: dir + "/logins.json", Content: logins, Mode: 0o644, ModTime: soon(lastLogin)},
		{Path: dir + "/cookies.sqlite", Content: jar, Mode: 0o644, ModTime: used},
	}, nil
}
