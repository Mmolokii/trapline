package bait

import (
	"crypto/rsa"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"math/rand/v2"
	"net/url"
	"strings"
	"time"
)

// Cloud decoys (#148). gcloud and the Azure CLI read everything in
// ~/.config/gcloud and ~/.azure themselves, so these go elsewhere, where
// people put keys and old copies.

// rsaPrime returns a prime p of the given size with its two top bits set, so
// that the product of two has exactly twice the bits, and with p-1 coprime
// to e.
func rsaPrime(r *rand.Rand, bits int, e *big.Int) *big.Int {
	one := big.NewInt(1)
	for {
		b := randBytes(r, bits/8)
		b[0] |= 0xc0
		b[len(b)-1] |= 1
		p := new(big.Int).SetBytes(b)
		if p.ProbablyPrime(20) && new(big.Int).GCD(nil, nil, e, new(big.Int).Sub(p, one)).Cmp(one) == 0 {
			return p
		}
	}
}

// rsaKey returns a 2048-bit key drawn from r. crypto/rsa.GenerateKey ignores
// the source it's given, and a Generator must be deterministic for its source.
func rsaKey(r *rand.Rand) (*rsa.PrivateKey, error) {
	one, e := big.NewInt(1), big.NewInt(65537)
	p, q := rsaPrime(r, 1024, e), rsaPrime(r, 1024, e)
	pm, qm := new(big.Int).Sub(p, one), new(big.Int).Sub(q, one)
	lcm := new(big.Int).Mul(pm, qm)
	lcm.Div(lcm, new(big.Int).GCD(nil, nil, pm, qm))
	k := &rsa.PrivateKey{
		PublicKey: rsa.PublicKey{N: new(big.Int).Mul(p, q), E: int(e.Int64())},
		D:         new(big.Int).ModInverse(e, lcm),
		Primes:    []*big.Int{p, q},
	}
	k.Precompute()
	if err := k.Validate(); err != nil {
		return nil, fmt.Errorf("rsa key: %w", err)
	}
	return k, nil
}

// GenerateGCPServiceAccount produces a Google Cloud service account key, named
// as Google's console names the download. The key inside is a real, freshly
// generated one that belongs to no account.
func GenerateGCPServiceAccount(r *rand.Rand, now time.Time) ([]File, error) {
	projects := []string{"billing", "analytics", "data-platform", "backend", "payments", "warehouse", "staging", "internal-tools", "mobile-app"}
	accounts := []string{"terraform", "deploy", "ci-deployer", "backup", "bigquery-export", "storage-admin", "github-actions", "etl-runner"}
	project := pick(r, projects) + pick(r, []string{"", "-prod", "-production"}) + "-" + randString(r, digits, 6)
	email := pick(r, accounts) + "@" + project + ".iam.gserviceaccount.com"
	keyID := randString(r, hexChars, 40)

	key, err := rsaKey(r)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, fmt.Errorf("encoding the key: %w", err)
	}
	fields := [][2]string{
		{"type", "service_account"},
		{"project_id", project},
		{"private_key_id", keyID},
		{"private_key", string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))},
		{"client_email", email},
		{"client_id", "1" + randString(r, "01", 1) + randString(r, digits, 19)},
		{"auth_uri", "https://accounts.google.com/o/oauth2/auth"},
		{"token_uri", "https://oauth2.googleapis.com/token"},
		{"auth_provider_x509_cert_url", "https://www.googleapis.com/oauth2/v1/certs"},
		{"client_x509_cert_url", "https://www.googleapis.com/robot/v1/metadata/x509/" + url.QueryEscape(email)},
		{"universe_domain", "googleapis.com"},
	}
	lines := make([]string, len(fields))
	for i, f := range fields {
		v, err := json.Marshal(f[1])
		if err != nil {
			return nil, fmt.Errorf("encoding %s: %w", f[0], err)
		}
		lines[i] = fmt.Sprintf("  %q: %s", f[0], v)
	}
	return []File{{
		Path:    project + "-" + keyID[:12] + ".json",
		Content: []byte("{\n" + strings.Join(lines, ",\n") + "\n}\n"),
		Mode:    0o600,
		ModTime: Backdate(r, now, MinAge, MaxAge),
	}}, nil
}

func formatUUID(b []byte) string {
	h := hex.EncodeToString(b)
	return h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}

// uuid4 returns a random (version 4) UUID.
func uuid4(r *rand.Rand) string {
	b := randBytes(r, 16)
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return formatUUID(b)
}

// uuid1 returns a version 1 UUID made at t, as Python's uuid.uuid1 does, for a
// random network card.
func uuid1(r *rand.Rand, t time.Time) string {
	const gregorianToUnix = 122192928000000000      // in 100 ns steps
	n := uint64(t.UnixNano()/100 + gregorianToUnix) //nolint:gosec // t is within a few years of now
	b := randBytes(r, 16)
	// The low 32 bits of the time come first, then the middle 16, then the high.
	binary.BigEndian.PutUint64(b, n<<32|n>>16&0xffff0000|n>>48)
	b[6] = b[6]&0x0f | 0x10
	b[8] = b[8]&0x3f | 0x80
	b[10] &^= 0x03 // a maker's unicast address
	return formatUUID(b)
}

// GenerateAzureCLI produces what the Azure CLI keeps after
// `az login --service-principal`: the secret, in the clear, and the list of
// subscriptions.
func GenerateAzureCLI(r *rand.Rand, now time.Time) ([]File, error) {
	tenant, client := uuid4(r), uuid4(r)
	// Entra ID's client secrets: three characters, a digit, "Q~", and 34 more.
	secret := randString(r, alnum, 3) + randString(r, digits, 1) + "Q~" + randString(r, alnum+"_~.-", 34)
	entries := fmt.Sprintf("[\n    {\n        \"tenant\": %q,\n        \"client_id\": %q,\n        \"client_secret\": %q\n    }\n]", tenant, client, secret)

	names := []string{"Production", "Staging", "Pay-As-You-Go", "Shared Services", "Development", "Data Platform"}
	r.Shuffle(len(names), func(i, j int) { names[i], names[j] = names[j], names[i] })
	subs := make([]string, 1+r.IntN(3))
	def := r.IntN(len(subs))
	for i := range subs {
		subs[i] = fmt.Sprintf(`{"id": %q, "name": %q, "state": "Enabled", "user": {"name": %q, "type": "servicePrincipal"}, "isDefault": %t, "tenantId": %q, "environmentName": "AzureCloud", "homeTenantId": %q, "managedByTenants": []}`,
			uuid4(r), names[i], client, i == def, tenant, tenant)
	}
	login := Backdate(r, now, MinAge+time.Minute, MaxAge)
	installed := login.Add(-time.Hour - time.Duration(r.Int64N(int64(90*24*time.Hour))))
	// The CLI writes this file with a byte order mark.
	profile := "\ufeff" + fmt.Sprintf(`{"installationId": %q, "subscriptions": [%s]}`, uuid1(r, installed), strings.Join(subs, ", "))
	return []File{
		{Path: "service_principal_entries.json", Content: []byte(entries), Mode: 0o600, ModTime: login},
		{Path: "azureProfile.json", Content: []byte(profile), Mode: 0o644, ModTime: login.Add(time.Duration(200+r.IntN(4000)) * time.Millisecond)},
	}, nil
}
