package bait

import (
	"bytes"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

// jsonKeys returns the keys of the JSON object in b, in order.
func jsonKeys(t *testing.T, b []byte) []string {
	t.Helper()
	d := json.NewDecoder(bytes.NewReader(b))
	if tok, err := d.Token(); err != nil || tok != json.Delim('{') {
		t.Fatalf("not an object: %v, %v", tok, err)
	}
	var keys []string
	for d.More() {
		k, err := d.Token()
		if err != nil {
			t.Fatal(err)
		}
		keys = append(keys, k.(string))
		var skip json.RawMessage
		if err := d.Decode(&skip); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := d.Token(); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Token(); err != io.EOF {
		t.Fatalf("something follows the object: %v", err)
	}
	return keys
}

func TestGCPServiceAccountKey(t *testing.T) {
	path := regexp.MustCompile(`^[a-z][a-z-]+-[0-9]{6}-[0-9a-f]{12}\.json$`)
	for seed := range byte(5) {
		files := genOnce(t, GenerateGCPServiceAccount, seed)
		if len(files) != 1 || files[0].Mode != 0o600 || !path.MatchString(files[0].Path) {
			t.Fatalf("%+v", files)
		}
		b := files[0].Content
		want := []string{
			"type", "project_id", "private_key_id", "private_key", "client_email", "client_id",
			"auth_uri", "token_uri", "auth_provider_x509_cert_url", "client_x509_cert_url", "universe_domain",
		}
		if got := jsonKeys(t, b); !slices.Equal(got, want) {
			t.Errorf("keys %v", got)
		}
		var k map[string]string
		if err := json.Unmarshal(b, &k); err != nil {
			t.Fatal(err)
		}
		// Google names the file after the project and the key.
		if files[0].Path != k["project_id"]+"-"+k["private_key_id"][:12]+".json" || len(k["private_key_id"]) != 40 {
			t.Errorf("%s for project %s, key %s", files[0].Path, k["project_id"], k["private_key_id"])
		}
		if k["type"] != "service_account" || !strings.HasSuffix(k["client_email"], "@"+k["project_id"]+".iam.gserviceaccount.com") {
			t.Errorf("%s, %s", k["type"], k["client_email"])
		}
		if k["client_x509_cert_url"] != "https://www.googleapis.com/robot/v1/metadata/x509/"+url.QueryEscape(k["client_email"]) {
			t.Error(k["client_x509_cert_url"])
		}
		if !regexp.MustCompile(`^1[01][0-9]{19}$`).MatchString(k["client_id"]) {
			t.Error(k["client_id"])
		}
		if !bytes.HasPrefix(b, []byte("{\n  \"type\": ")) || !bytes.HasSuffix(b, []byte("\n}\n")) {
			t.Errorf("layout: %q…", b[:20])
		}
		block, rest := pem.Decode([]byte(k["private_key"]))
		if block == nil || block.Type != "PRIVATE KEY" || len(rest) != 0 {
			t.Fatal("not one PKCS #8 PEM block")
		}
		parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		key, ok := parsed.(*rsa.PrivateKey)
		if !ok || key.N.BitLen() != 2048 || key.E != 65537 || key.Validate() != nil {
			t.Errorf("key: %T", parsed)
		}
	}
}

// TestGeneratedKeysAreDeterministic: the same source gives the same key, as
// Generator promises; crypto/rsa's own generator doesn't.
func TestGeneratedKeysAreDeterministic(t *testing.T) {
	a, b := genOnce(t, GenerateGCPServiceAccount, 9), genOnce(t, GenerateGCPServiceAccount, 9)
	if a[0].Path != b[0].Path || !bytes.Equal(a[0].Content, b[0].Content) {
		t.Error("two keys from one seed differ")
	}
}

var guid = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

// TestAzureCLIFolder checks against azure-cli's _profile.py, _session.py and
// auth/identity.py.
func TestAzureCLIFolder(t *testing.T) {
	for seed := range byte(30) {
		files := genOnce(t, GenerateAzureCLI, seed)
		if len(files) != 2 || files[0].Path != "service_principal_entries.json" || files[1].Path != "azureProfile.json" {
			t.Fatalf("%+v", files)
		}
		// msal_extensions makes the first 0600; the other gets the umask's.
		if files[0].Mode != 0o600 || files[1].Mode != 0o644 {
			t.Errorf("modes %v, %v", files[0].Mode, files[1].Mode)
		}
		// Logging in writes the secret, then the profile.
		if gap := files[1].ModTime.Sub(files[0].ModTime); gap <= 0 || gap > 10*time.Second {
			t.Errorf("the profile was written %v after the secret", gap)
		}

		var entries []map[string]string
		if err := json.Unmarshal(files[0].Content, &entries); err != nil || len(entries) != 1 {
			t.Fatalf("%v: %s", err, files[0].Content)
		}
		e := entries[0]
		if !guid.MatchString(e["tenant"]) || !guid.MatchString(e["client_id"]) || len(e) != 3 ||
			!regexp.MustCompile(`^[a-zA-Z0-9_~.]{3}\dQ~[a-zA-Z0-9_~.-]{34}$`).MatchString(e["client_secret"]) {
			t.Errorf("%v", e)
		}
		// json.dumps(content, indent=4)
		if want := "[\n    {\n        \"tenant\": \"" + e["tenant"] + "\",\n        \"client_id\": \"" + e["client_id"] + "\",\n        \"client_secret\": \"" + e["client_secret"] + "\"\n    }\n]"; string(files[0].Content) != want {
			t.Errorf("layout:\n%s", files[0].Content)
		}

		profile, ok := bytes.CutPrefix(files[1].Content, []byte("\xef\xbb\xbf")) // utf-8-sig
		if !ok {
			t.Error("no byte order mark")
		}
		if bytes.Contains(profile, []byte("\n")) || !bytes.HasPrefix(profile, []byte(`{"installationId": "`)) || !bytes.Contains(profile, []byte(`, "subscriptions": [{"id": "`)) {
			t.Errorf("not laid out as json.dump does: %s", profile)
		}
		var p struct {
			InstallationID string `json:"installationId"`
			Subscriptions  []json.RawMessage
		}
		if err := json.Unmarshal(profile, &p); err != nil || len(p.Subscriptions) == 0 {
			t.Fatalf("%v: %s", err, profile)
		}
		if at, ok := uuid1Time(p.InstallationID); !ok || at.After(files[0].ModTime) || files[0].ModTime.Sub(at) > 91*24*time.Hour {
			t.Errorf("installation ID %s made at %v, files at %v", p.InstallationID, at, files[0].ModTime)
		}
		defaults := 0
		for _, raw := range p.Subscriptions {
			if got, want := jsonKeys(t, raw), []string{"id", "name", "state", "user", "isDefault", "tenantId", "environmentName", "homeTenantId", "managedByTenants"}; !slices.Equal(got, want) {
				t.Errorf("keys %v", got)
			}
			var s struct {
				ID, Name, State, TenantID, HomeTenantID, EnvironmentName string
				IsDefault                                                bool
				User                                                     struct{ Name, Type string }
			}
			if err := json.Unmarshal(raw, &s); err != nil {
				t.Fatal(err)
			}
			if s.IsDefault {
				defaults++
			}
			if !guid.MatchString(s.ID) || s.Name == "" || s.State != "Enabled" || s.TenantID != e["tenant"] || s.HomeTenantID != e["tenant"] ||
				s.EnvironmentName != "AzureCloud" || s.User.Name != e["client_id"] || s.User.Type != "servicePrincipal" {
				t.Errorf("%+v", s)
			}
		}
		if defaults != 1 {
			t.Errorf("%d default subscriptions", defaults)
		}
	}
}

// uuid1Time returns when a version 1 UUID was made.
func uuid1Time(s string) (time.Time, bool) {
	m := regexp.MustCompile(`^([0-9a-f]{8})-([0-9a-f]{4})-1([0-9a-f]{3})-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`).FindStringSubmatch(s)
	if m == nil {
		return time.Time{}, false
	}
	var n int64
	for _, c := range m[3] + m[2] + m[1] {
		n = n<<4 | int64(strings.IndexRune(hexChars, c))
	}
	return time.Date(1582, 10, 15, 0, 0, 0, 0, time.UTC).AddDate(0, 0, int(n/864e9)).Add(time.Duration(n%864e9) * 100), true
}

// TestCloudDecoysStayOutOfTheToolsFolders: gcloud and the Azure CLI, and the
// libraries that share their logins, read everything in their own folders.
func TestCloudDecoysStayOutOfTheToolsFolders(t *testing.T) {
	n := 0
	for _, c := range Catalog() {
		if c.Name != "gcp" && c.Name != "azure" {
			continue
		}
		for _, d := range c.Decoys {
			for _, root := range d.Roots {
				n++
				for _, own := range []string{".azure", ".config/gcloud", ".config"} {
					if strings.EqualFold(root, own) || strings.HasPrefix(strings.ToLower(root), own+"/") {
						t.Errorf("%s goes into ~/%s", d.Name, root)
					}
				}
			}
		}
	}
	if n < 4 {
		t.Errorf("only %d roots checked", n)
	}
}
