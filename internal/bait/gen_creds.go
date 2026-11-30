package bait

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"math/rand/v2"
	"strings"
	"time"
)

// Credential decoys (#17): files placed next to, never in, the paths real
// tools read (ADR 0007 rule 2). Names are drawn per install from plausible
// sets, so no single name marks a bait.

const (
	upperBase32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
	base64Chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	alnum       = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	lowerAlnum  = "abcdefghijklmnopqrstuvwxyz0123456789"
	hexChars    = "0123456789abcdef"
	digits      = "0123456789"
)

func pick[T any](r *rand.Rand, xs []T) T { return xs[r.IntN(len(xs))] }

func randString(r *rand.Rand, alphabet string, n int) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = alphabet[r.IntN(len(alphabet))]
	}
	return string(b)
}

func randBytes(r *rand.Rand, n int) []byte {
	b := make([]byte, n)
	for i := 0; i < n; i += 8 {
		var w [8]byte
		binary.LittleEndian.PutUint64(w[:], r.Uint64())
		copy(b[i:], w[:])
	}
	return b
}

// awsKeyPair returns an access key ID and secret shaped like real long-term
// IAM user keys (AKIA + 16 base32 characters; 40 base64 characters).
func awsKeyPair(r *rand.Rand) (id, secret string) {
	return "AKIA" + randString(r, upperBase32, 16), randString(r, base64Chars, 40)
}

// GenerateAWSCredentials produces a backup of an AWS shared-credentials file,
// in valid INI, for ~/.aws (never ~/.aws/credentials itself).
func GenerateAWSCredentials(r *rand.Rand, now time.Time) ([]File, error) {
	names := []string{"credentials.bak", "credentials.old", "credentials.backup", "credentials.orig", "credentials.save"}
	profiles := []string{"prod", "production", "staging", "admin", "deploy", "terraform", "ci", "billing", "legacy", "personal"}
	r.Shuffle(len(profiles), func(i, j int) { profiles[i], profiles[j] = profiles[j], profiles[i] })
	sections := append([]string{"default"}, profiles[:r.IntN(3)]...)
	var b strings.Builder
	for i, s := range sections {
		if i > 0 {
			b.WriteString("\n")
		}
		id, secret := awsKeyPair(r)
		fmt.Fprintf(&b, "[%s]\naws_access_key_id = %s\naws_secret_access_key = %s\n", s, id, secret)
	}
	return []File{{Path: pick(r, names), Content: []byte(b.String()), Mode: 0o600, ModTime: Backdate(r, now, MinAge, MaxAge)}}, nil
}

// sshString appends an SSH wire-format string (uint32 length, bytes).
func sshString(b, s []byte) []byte {
	b = binary.BigEndian.AppendUint32(b, uint32(len(s))) //nolint:gosec // lengths here are tiny
	return append(b, s...)
}

// GenerateSSHKey produces an unencrypted OpenSSH ed25519 private key and its
// .pub, under a name ssh never offers automatically. The key is a real,
// freshly generated key that is authorized nowhere.
func GenerateSSHKey(r *rand.Rand, now time.Time) ([]File, error) {
	names := []string{
		"id_ed25519_github_old", "id_ed25519_gitlab", "id_ed25519_work", "id_ed25519_deploy",
		"id_ed25519_backup", "id_ed25519_bastion", "id_ed25519_prod", "id_ed25519_old",
	}
	users := []string{"alex", "sam", "jordan", "chris", "taylor", "morgan", "jamie", "casey", "dev", "admin"}
	hosts := []string{"MacBook-Pro.local", "MacBook-Air.local", "Mac-mini.local", "iMac.local", "Mac-Studio.local"}
	user := pick(r, users)
	comment := user + "@" + strings.ToUpper(user[:1]) + user[1:] + "s-" + pick(r, hosts)

	key := ed25519.NewKeyFromSeed(randBytes(r, ed25519.SeedSize))
	pub := key.Public().(ed25519.PublicKey)
	typ := []byte("ssh-ed25519")
	pubBlob := sshString(sshString(nil, typ), pub)

	check := r.Uint32()
	priv := binary.BigEndian.AppendUint32(nil, check)
	priv = binary.BigEndian.AppendUint32(priv, check)
	priv = sshString(priv, typ)
	priv = sshString(priv, pub)
	priv = sshString(priv, key)
	priv = sshString(priv, []byte(comment))
	for i := byte(1); len(priv)%8 != 0; i++ {
		priv = append(priv, i)
	}

	body := []byte("openssh-key-v1\x00")
	body = sshString(body, []byte("none")) // cipher
	body = sshString(body, []byte("none")) // kdf
	body = sshString(body, nil)            // kdf options
	body = binary.BigEndian.AppendUint32(body, 1)
	body = sshString(body, pubBlob)
	body = sshString(body, priv)

	enc := base64.StdEncoding.EncodeToString(body)
	var pem strings.Builder
	pem.WriteString("-----BEGIN OPENSSH PRIVATE KEY-----\n")
	for len(enc) > 70 { // ssh-keygen wraps at 70 columns
		pem.WriteString(enc[:70] + "\n")
		enc = enc[70:]
	}
	pem.WriteString(enc + "\n-----END OPENSSH PRIVATE KEY-----\n")

	name := pick(r, names)
	created := Backdate(r, now, MinAge, MaxAge)
	// ssh-keygen writes the .pub a moment after the key.
	pubTime := created.Add(time.Duration(1+r.IntN(900)) * time.Millisecond)
	return []File{
		{Path: name, Content: []byte(pem.String()), Mode: 0o600, ModTime: created},
		{Path: name + ".pub", Content: []byte("ssh-ed25519 " + base64.StdEncoding.EncodeToString(pubBlob) + " " + comment + "\n"), Mode: 0o644, ModTime: pubTime},
	}, nil
}

// GenerateDotenv produces a .env file in a new, plausibly named project
// folder.
func GenerateDotenv(r *rand.Rand, now time.Time) ([]File, error) {
	projects := []string{
		"billing-api", "payments-service", "admin-dashboard", "internal-tools", "customer-portal",
		"data-pipeline", "auth-service", "mobile-backend", "analytics-worker", "invoice-service",
		"partner-api", "ops-scripts",
	}
	dbs := []string{"app", "core", "main", "billing", "accounts", "prod"}
	project := pick(r, projects)
	db := pick(r, dbs)
	region := pick(r, []string{"us-east-1", "us-east-2", "us-west-2", "eu-west-1", "eu-central-1"})
	host := fmt.Sprintf("%s-prod.cluster-%s.%s.rds.amazonaws.com", db, randString(r, lowerAlnum, 12), region)
	awsID, awsSecret := awsKeyPair(r)

	vars := [][2]string{
		{"NODE_ENV", "production"},
		{"PORT", pick(r, []string{"3000", "8080", "4000", "5000"})},
		{"DATABASE_URL", fmt.Sprintf("postgres://%s_admin:%s@%s:5432/%s", db, randString(r, alnum, 24), host, db)},
	}
	optional := [][2]string{
		{"REDIS_URL", fmt.Sprintf("redis://:%s@cache-%s.%s.cache.amazonaws.com:6379/0", randString(r, alnum, 32), randString(r, lowerAlnum, 6), region)},
		{"JWT_SECRET", randString(r, hexChars, 64)},
		{"SESSION_SECRET", randString(r, alnum, 48)},
		{"STRIPE_SECRET_KEY", "sk_live_" + randString(r, alnum, 99)},
		{"STRIPE_WEBHOOK_SECRET", "whsec_" + randString(r, alnum, 32)},
		{"AWS_ACCESS_KEY_ID", awsID},
		{"AWS_SECRET_ACCESS_KEY", awsSecret},
		{"AWS_REGION", region},
		{"SENDGRID_API_KEY", "SG." + randString(r, alnum, 22) + "." + randString(r, alnum, 43)},
		{"OPENAI_API_KEY", "sk-proj-" + randString(r, alnum, 48)},
		{"GITHUB_TOKEN", "ghp_" + randString(r, alnum, 36)},
		{"SENTRY_DSN", fmt.Sprintf("https://%s@o%s.ingest.sentry.io/%s", randString(r, hexChars, 32), randString(r, digits, 6), randString(r, digits, 7))},
	}
	r.Shuffle(len(optional), func(i, j int) { optional[i], optional[j] = optional[j], optional[i] })
	vars = append(vars, optional[:4+r.IntN(5)]...)

	var b strings.Builder
	for _, v := range vars {
		b.WriteString(v[0] + "=" + v[1] + "\n")
	}
	return []File{{Path: project + "/.env", Content: []byte(b.String()), Mode: 0o644, ModTime: Backdate(r, now, MinAge, MaxAge)}}, nil
}
