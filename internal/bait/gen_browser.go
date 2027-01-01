package bait

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strings"
	"time"

	_ "github.com/mattn/go-sqlite3" // SQLite driver (ADR 0012)
)

// Chromium profile decoy (#16). The databases are real SQLite files written
// with mattn/go-sqlite3 (ADR 0012), with the schema, page size and meta rows
// Chrome itself writes (gen_browser_schema.go). Secrets are "v11" followed by
// random bytes of the length Chrome's AES-128-CBC would produce: the prefix
// Chrome 159 writes on macOS, with the login keychain and with the mock one.
// Nothing decrypts.

// ErrNoSQLite is returned when the binary was built without cgo, so the
// SQLite driver can't write databases (ADR 0012).
var ErrNoSQLite = errors.New("browser decoys need SQLite, which this build lacks (built with CGO_ENABLED=0)")

// windowsEpochOffset is the microseconds between 1601-01-01 and 1970-01-01:
// Chrome stores times as microseconds since 1601 (base::Time).
const windowsEpochOffset = 11644473600 * 1_000_000

func chromeTime(t time.Time) int64 { return t.UnixMicro() + windowsEpochOffset }

// between returns a random time in [from, to).
func between(r *rand.Rand, from, to time.Time) time.Time {
	d := to.Sub(from)
	if d <= 0 {
		return from
	}
	return from.Add(time.Duration(r.Int64N(int64(d))))
}

// chromeEncrypted returns what Chrome stores for an n-byte secret: "v11" and
// AES-128-CBC ciphertext with PKCS7 padding, here random.
func chromeEncrypted(r *rand.Rand, n int) []byte {
	return append([]byte("v11"), randBytes(r, (n/16+1)*16)...)
}

// buildDB creates a database with the given page size, runs the schema,
// lets fill insert rows, and returns the database file's bytes. It is built
// in a private temporary file rather than in memory: SQLite stamps its
// version in the header (bytes 92–99) only when it writes a file, as it did
// for Chrome's.
func buildDB(pageSize int, schema []string, fill func(*sql.Tx) error) ([]byte, error) {
	ctx := context.Background()
	dir, err := os.MkdirTemp("", "")
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.RemoveAll(dir) }()
	path := filepath.Join(dir, "db")
	db, err := sql.Open("sqlite3", "file:"+path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = db.Close() }()
	db.SetMaxOpenConns(1)
	if err := db.PingContext(ctx); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrNoSQLite, err)
	}
	if _, err := db.ExecContext(ctx, fmt.Sprintf("PRAGMA page_size = %d", pageSize)); err != nil {
		return nil, err
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	for _, s := range schema {
		if _, err := tx.ExecContext(ctx, s); err != nil {
			return nil, fmt.Errorf("%.40s…: %w", s, err)
		}
	}
	if err := fill(tx); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	if err := db.Close(); err != nil {
		return nil, err
	}
	return os.ReadFile(path) //nolint:gosec // G304: our own temporary file
}

// insertMeta writes sql::MetaTable's rows.
func insertMeta(tx *sql.Tx, version, compatible string, extra ...[2]string) error {
	rows := append([][2]string{{"mmap_status", "-1"}, {"version", version}, {"last_compatible_version", compatible}}, extra...)
	for _, kv := range rows {
		if _, err := tx.ExecContext(context.Background(), "INSERT INTO meta (key, value) VALUES (?, ?)", kv[0], kv[1]); err != nil {
			return err
		}
	}
	return nil
}

// site is a login form as Chrome records it.
type site struct {
	origin, action, userEl, passEl, realm string
	email                                 bool // the username is an email address
}

var loginSites = []site{
	{"https://accounts.google.com/v3/signin/identifier", "https://accounts.google.com/v3/signin/identifier", "identifier", "Passwd", "https://accounts.google.com/", true},
	{"https://github.com/login", "https://github.com/session", "login", "password", "https://github.com/", false},
	{"https://www.amazon.com/ap/signin", "https://www.amazon.com/ap/signin", "email", "password", "https://www.amazon.com/", true},
	{"https://www.paypal.com/signin", "https://www.paypal.com/signin", "login_email", "login_password", "https://www.paypal.com/", true},
	{"https://login.microsoftonline.com/common/login", "https://login.microsoftonline.com/common/login", "loginfmt", "passwd", "https://login.microsoftonline.com/", true},
	{"https://www.linkedin.com/login", "https://www.linkedin.com/checkpoint/lg/login-submit", "session_key", "session_password", "https://www.linkedin.com/", true},
	{"https://discord.com/login", "https://discord.com/login", "email", "password", "https://discord.com/", true},
	{"https://www.coinbase.com/signin", "https://www.coinbase.com/signin", "email", "password", "https://www.coinbase.com/", true},
	{"https://accounts.binance.com/en/login", "https://accounts.binance.com/en/login", "username", "password", "https://accounts.binance.com/", true},
	{"https://x.com/i/flow/login", "", "text", "password", "https://x.com/", false},
	{"https://www.facebook.com/login/", "https://www.facebook.com/login/device-based/regular/login/", "email", "pass", "https://www.facebook.com/", true},
	{"https://www.reddit.com/login/", "https://www.reddit.com/login/", "username", "password", "https://www.reddit.com/", false},
	{"https://id.atlassian.com/login", "https://id.atlassian.com/login", "username", "password", "https://id.atlassian.com/", true},
	{"https://signin.aws.amazon.com/signin", "https://signin.aws.amazon.com/signin", "username", "password", "https://signin.aws.amazon.com/", false},
	{"https://www.netflix.com/login", "https://www.netflix.com/login", "userLoginId", "password", "https://www.netflix.com/", true},
	{"https://www.dropbox.com/login", "https://www.dropbox.com/login", "login_email", "login_password", "https://www.dropbox.com/", true},
	{"https://app.kraken.com/sign-in", "https://app.kraken.com/sign-in", "username", "password", "https://app.kraken.com/", false},
	{"https://www.notion.so/login", "https://www.notion.so/login", "email", "password", "https://www.notion.so/", true},
}

var (
	firstNames   = []string{"alex", "sam", "jordan", "taylor", "chris", "morgan", "jamie", "casey", "riley", "drew", "pat", "lee", "robin", "kim", "dana"}
	lastNames    = []string{"smith", "johnson", "lee", "brown", "garcia", "miller", "davis", "martin", "clark", "lewis", "walker", "young", "king", "wright", "hill"}
	mailDomains  = []string{"gmail.com", "icloud.com", "outlook.com", "proton.me", "yahoo.com", "hotmail.com"}
	profileNames = []string{"Work", "Personal", "Main", "Me", "Home"}
)

// identity is the person a profile belongs to.
type identity struct{ first, last, email, handle string }

func newIdentity(r *rand.Rand) identity {
	f, l := pick(r, firstNames), pick(r, lastNames)
	sep := pick(r, []string{".", "", "_"})
	num := ""
	if r.IntN(2) == 0 {
		num = fmt.Sprint(r.IntN(99) + 1)
	}
	return identity{
		first: f, last: l,
		email:  f + sep + l + num + "@" + pick(r, mailDomains),
		handle: f + l[:1+r.IntN(len(l)-1)] + fmt.Sprint(r.IntN(9000)+100),
	}
}

func loginData(r *rand.Rand, id identity, from, to time.Time) ([]byte, error) {
	return buildDB(2048, loginDataSchema, func(tx *sql.Tx) error {
		if err := insertMeta(tx, "43", "40"); err != nil {
			return err
		}
		sites := append([]site{}, loginSites...)
		r.Shuffle(len(sites), func(i, j int) { sites[i], sites[j] = sites[j], sites[i] })
		n := 4 + r.IntN(9)
		for i, s := range sites[:n+r.IntN(3)] {
			created := between(r, from, to)
			used := between(r, created, to)
			if i >= n { // "never save" for this site
				_, err := tx.ExecContext(context.Background(), `INSERT INTO logins (origin_url, action_url, username_element, username_value, password_element, password_value, submit_element, signon_realm, date_created, blacklisted_by_user, scheme, password_type, times_used, display_name, icon_url, federation_url, skip_zero_click, generation_upload_status, date_last_used, date_password_modified, sharing_notification_displayed, date_last_filled, actor_login_approved) VALUES (?, '', '', '', '', X'', '', ?, ?, 1, 0, 0, 0, '', '', '', 0, 0, 0, 0, 0, 0, 0)`,
					strings.TrimSuffix(s.realm, "/")+"/", s.realm, chromeTime(created))
				if err != nil {
					return err
				}
				continue
			}
			user := id.handle
			if s.email {
				user = id.email
			}
			_, err := tx.ExecContext(context.Background(), `INSERT INTO logins (origin_url, action_url, username_element, username_value, password_element, password_value, submit_element, signon_realm, date_created, blacklisted_by_user, scheme, password_type, times_used, display_name, icon_url, federation_url, skip_zero_click, generation_upload_status, date_last_used, date_password_modified, sharing_notification_displayed, date_last_filled, actor_login_approved) VALUES (?, ?, ?, ?, ?, ?, '', ?, ?, 0, 0, ?, ?, '', '', '', 0, 0, ?, ?, 0, ?, 0)`,
				s.origin, s.action, s.userEl, user, s.passEl, chromeEncrypted(r, 8+r.IntN(17)), s.realm,
				chromeTime(created), r.IntN(2), r.IntN(40), chromeTime(used), chromeTime(created), chromeTime(used))
			if err != nil {
				return err
			}
		}
		return nil
	})
}

// cookieSite is a site and the persistent cookies it sets.
type cookieSite struct {
	host  string
	names []string
}

var cookieSites = []cookieSite{
	{".google.com", []string{"SID", "HSID", "SSID", "APISID", "SAPISID", "__Secure-1PSID", "__Secure-3PSID", "NID", "AEC"}},
	{".youtube.com", []string{"VISITOR_INFO1_LIVE", "YSC", "PREF", "LOGIN_INFO", "__Secure-3PSID"}},
	{"github.com", []string{"_gh_sess", "user_session", "__Host-user_session_same_site"}},
	{".github.com", []string{"logged_in", "dotcom_user", "_octo"}},
	{".amazon.com", []string{"session-id", "session-id-time", "ubid-main", "x-main", "at-main", "sess-at-main"}},
	{".paypal.com", []string{"LANG", "ts", "ts_c", "enforce_policy", "nsid"}},
	{".linkedin.com", []string{"li_at", "JSESSIONID", "bcookie", "lidc"}},
	{".discord.com", []string{"__dcfduid", "__sdcfduid", "locale"}},
	{".coinbase.com", []string{"coinbase_device_id", "cb_dm", "advertising_sharing_consent"}},
	{".x.com", []string{"auth_token", "ct0", "guest_id", "twid"}},
	{".reddit.com", []string{"reddit_session", "token_v2", "loid", "csv"}},
	{".microsoft.com", []string{"MUID", "MC1", "MSFPC"}},
	{".stackoverflow.com", []string{"prov", "acct"}},
	{".notion.so", []string{"token_v2", "notion_browser_id", "notion_user_id"}},
}

func cookies(r *rand.Rand, from, to time.Time) ([]byte, error) {
	return buildDB(4096, cookiesSchema, func(tx *sql.Tx) error {
		if err := insertMeta(tx, "24", "24"); err != nil {
			return err
		}
		sites := append([]cookieSite{}, cookieSites...)
		r.Shuffle(len(sites), func(i, j int) { sites[i], sites[j] = sites[j], sites[i] })
		for _, s := range sites[:5+r.IntN(len(sites)-4)] {
			for _, name := range s.names {
				if r.IntN(4) == 0 {
					continue
				}
				created := between(r, from, to)
				accessed := between(r, created, to)
				expires := created.Add(time.Duration(30+r.IntN(370)) * 24 * time.Hour) // Chrome caps at 400 days
				secure := 0
				if strings.HasPrefix(name, "__") || r.IntN(5) > 0 {
					secure = 1
				}
				_, err := tx.ExecContext(context.Background(), `INSERT INTO cookies (creation_utc, host_key, top_frame_site_key, name, value, encrypted_value, path, expires_utc, is_secure, is_httponly, last_access_utc, has_expires, is_persistent, priority, samesite, source_scheme, source_port, last_update_utc, source_type, has_cross_site_ancestor) VALUES (?, ?, '', ?, '', ?, '/', ?, ?, ?, ?, 1, 1, 1, ?, 2, 443, ?, 1, 1)`,
					chromeTime(created), s.host, name,
					chromeEncrypted(r, 32+16+r.IntN(180)), // SHA-256 of the host, then the value
					chromeTime(expires), secure, r.IntN(2), chromeTime(accessed),
					pick(r, []int{-1, -1, 0, 1}), chromeTime(created))
				if err != nil {
					return err
				}
			}
		}
		return nil
	})
}

func webData(r *rand.Rand, created time.Time) ([]byte, error) {
	return buildDB(2048, webDataSchema, func(tx *sql.Tx) error {
		if err := insertMeta(tx, "161", "160", webDataMeta...); err != nil {
			return err
		}
		t := chromeTime(created)
		for _, row := range keywordRows {
			vals := make([]any, 0, len(row)+1)
			for _, v := range row {
				vals = append(vals, v)
			}
			if row[24] != "0" { // starter pack: dated when the profile was created
				t += 2 + r.Int64N(20)
				vals[7], vals[13] = t, t
			}
			vals = append(vals, chromeEncrypted(r, 32)) // url_hash: SHA-256, encrypted
			if _, err := tx.ExecContext(context.Background(), keywordInsert, vals...); err != nil {
				return err
			}
		}
		return nil
	})
}

// localState is the profile directory's Local State: the browser-neutral
// keys a recently used profile has (from Chrome 158's), written compactly as
// Chrome does.
func localState(r *rand.Rand, created, lastUsed time.Time) ([]byte, error) {
	name, defaultName := "Person 1", true
	if r.IntN(2) == 0 {
		name, defaultName = pick(r, profileNames), false
	}
	ct := func(t time.Time) string { return fmt.Sprint(chromeTime(t)) }
	tabs := 1 + r.IntN(30)
	state := map[string]any{
		"autofill":                            map[string]any{"ablation_seed": base64.StdEncoding.EncodeToString(randBytes(r, 8))},
		"breadcrumbs":                         map[string]any{"enabled": false, "enabled_time": ct(created)},
		"hardware_acceleration_mode_previous": true,
		"legacy":                              map[string]any{"profile": map[string]any{"name": map[string]any{"migrated": true}}},
		"profile": map[string]any{
			"info_cache": map[string]any{"Default": map[string]any{
				"active_time":                     float64(lastUsed.Unix()) + float64(r.IntN(1e6))/1e6,
				"avatar_icon":                     fmt.Sprintf("chrome://theme/IDR_PROFILE_AVATAR_%d", r.IntN(56)),
				"background_apps":                 false,
				"force_signin_profile_locked":     false,
				"gaia_id":                         "",
				"is_consented_primary_account":    false,
				"is_ephemeral":                    false,
				"is_using_default_avatar":         defaultName,
				"is_using_default_name":           defaultName,
				"managed_user_id":                 "",
				"metrics_bucket_index":            1,
				"name":                            name,
				"signin.with_credential_provider": false,
				"user_name":                       "",
			}},
			"last_active_profiles":    []string{"Default"},
			"metrics":                 map[string]any{"next_bucket_index": 2},
			"profile_counts_reported": ct(lastUsed),
			"profiles_order":          []string{"Default"},
		},
		"session_id_generator_last_value": fmt.Sprint(r.Int32()),
		"tab_stats": map[string]any{
			"last_daily_sample":   ct(lastUsed),
			"max_tabs_per_window": tabs,
			"total_tab_count_max": tabs + r.IntN(10),
			"window_count_max":    1 + r.IntN(4),
			"discards_external":   0,
			"discards_urgent":     0,
			"reloads_external":    0,
			"reloads_urgent":      0,
		},
		"uninstall_metrics": map[string]any{"installation_date2": fmt.Sprint(created.Unix())},
		"user_experience_metrics": map[string]any{
			"low_entropy_source3":       r.IntN(8000),
			"pseudo_low_entropy_source": r.IntN(8000),
			"provisional_client_id":     uuid(r),
			"stability":                 map[string]any{"exited_cleanly": true, "browser_last_live_timestamp": ct(lastUsed)},
		},
		"was": map[string]any{"restarted": false},
	}
	return json.Marshal(state)
}

func uuid(r *rand.Rand) string {
	b := randBytes(r, 16)
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return formatUUID(b)
}

// GenerateChromiumProfile produces a Chromium-family browser's user data
// directory: Local State and the Default profile's Login Data, Cookies and
// Web Data, and the MetaMask extension's storage. Files are 0600, as Chrome writes them; the planner creates the
// directories 0700.
//
// Known gaps: the empty -journal files Chrome leaves beside each database
// are not created (an empty file can't carry install-unique content), and
// the profile has none of Chrome's other files (History, Preferences, …).
func GenerateChromiumProfile(r *rand.Rand, now time.Time) ([]File, error) {
	id := newIdentity(r)
	mtimes := map[string]time.Time{}
	paths := []string{"Local State", "Default/Login Data", "Default/Cookies", "Default/Web Data"}
	for _, p := range paths {
		mtimes[p] = Backdate(r, now, MinAge, MaxAge)
	}
	wallet := Backdate(r, now, MinAge, MaxAge-time.Hour)
	earliest := wallet
	for _, t := range mtimes {
		if t.Before(earliest) {
			earliest = t
		}
	}
	// The profile was created up to a year before the earliest file was
	// last written; rows are dated between then and each file's mtime.
	created := earliest.Add(-time.Duration(r.Int64N(int64(365 * 24 * time.Hour))))

	files := make([]File, 0, len(paths))
	for _, p := range paths {
		var b []byte
		var err error
		switch p {
		case "Local State":
			b, err = localState(r, created, mtimes[p])
		case "Default/Login Data":
			b, err = loginData(r, id, created, mtimes[p])
		case "Default/Cookies":
			b, err = cookies(r, created, mtimes[p])
		case "Default/Web Data":
			b, err = webData(r, created)
		}
		if err != nil {
			return nil, fmt.Errorf("%s: %w", p, err)
		}
		files = append(files, File{Path: p, Content: b, Mode: 0o600, ModTime: mtimes[p]})
	}
	extension, err := metaMaskStorage(r, wallet)
	if err != nil {
		return nil, fmt.Errorf("MetaMask: %w", err)
	}
	return append(files, extension...), nil
}
