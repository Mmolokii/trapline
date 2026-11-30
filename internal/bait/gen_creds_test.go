package bait

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"testing"
)

func genOnce(t *testing.T, g Generator, seed byte) []File {
	t.Helper()
	files, err := g(NewSeededRand([32]byte{seed}), testNow)
	if err != nil {
		t.Fatal(err)
	}
	return files
}

// parseINI is a strict parser for the AWS shared-credentials format: section
// headers, `key = value` lines, blank lines. Anything else is an error.
func parseINI(b []byte) (map[string]map[string]string, error) {
	out := map[string]map[string]string{}
	var cur map[string]string
	sc := bufio.NewScanner(bytes.NewReader(b))
	for n := 1; sc.Scan(); n++ {
		line := sc.Text()
		switch {
		case strings.TrimSpace(line) == "":
		case strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]"):
			name := line[1 : len(line)-1]
			if name == "" || out[name] != nil {
				return nil, fmt.Errorf("line %d: empty or repeated section %q", n, name)
			}
			cur = map[string]string{}
			out[name] = cur
		default:
			k, v, ok := strings.Cut(line, " = ")
			if !ok || cur == nil || k == "" || v == "" {
				return nil, fmt.Errorf("line %d: not a key = value inside a section: %q", n, line)
			}
			if _, dup := cur[k]; dup {
				return nil, fmt.Errorf("line %d: repeated key %q", n, k)
			}
			cur[k] = v
		}
	}
	return out, nil
}

var (
	accessKeyID = regexp.MustCompile(`^AKIA[A-Z2-7]{16}$`)
	secretKey   = regexp.MustCompile(`^[A-Za-z0-9+/]{40}$`)
)

func TestAWSCredentialsAreValidINI(t *testing.T) {
	for seed := range byte(30) {
		files := genOnce(t, GenerateAWSCredentials, seed)
		if len(files) != 1 {
			t.Fatalf("files = %d", len(files))
		}
		f := files[0]
		if !strings.HasPrefix(f.Path, "credentials.") || strings.Contains(f.Path, "/") || f.Mode != 0o600 {
			t.Errorf("path %q mode %v", f.Path, f.Mode)
		}
		ini, err := parseINI(f.Content)
		if err != nil {
			t.Fatalf("not valid INI: %v\n%s", err, f.Content)
		}
		if ini["default"] == nil || len(ini) > 3 {
			t.Errorf("profiles = %d, want default plus up to two more", len(ini))
		}
		for name, kv := range ini {
			if len(kv) != 2 || !accessKeyID.MatchString(kv["aws_access_key_id"]) || !secretKey.MatchString(kv["aws_secret_access_key"]) {
				t.Errorf("profile %s = %v", name, kv)
			}
		}
	}
}

// parseOpenSSHKey decodes an unencrypted openssh-key-v1 private key
// (PROTOCOL.key in OpenSSH) and returns its ed25519 key and comment.
func parseOpenSSHKey(b []byte) (ed25519.PrivateKey, string, error) {
	block, rest := pem.Decode(b)
	if block == nil || block.Type != "OPENSSH PRIVATE KEY" || len(bytes.TrimSpace(rest)) != 0 {
		return nil, "", errors.New("not a single OPENSSH PRIVATE KEY PEM block")
	}
	d := block.Bytes
	magic := "openssh-key-v1\x00"
	if !bytes.HasPrefix(d, []byte(magic)) {
		return nil, "", errors.New("bad magic")
	}
	d = d[len(magic):]
	str := func() ([]byte, error) {
		if len(d) < 4 {
			return nil, errors.New("truncated")
		}
		n := binary.BigEndian.Uint32(d)
		if uint32(len(d)-4) < n {
			return nil, errors.New("truncated string")
		}
		s := d[4 : 4+n]
		d = d[4+n:]
		return s, nil
	}
	u32 := func() (uint32, error) {
		if len(d) < 4 {
			return 0, errors.New("truncated")
		}
		v := binary.BigEndian.Uint32(d)
		d = d[4:]
		return v, nil
	}
	for _, want := range []string{"none", "none", ""} { // cipher, kdf, kdf options
		s, err := str()
		if err != nil || string(s) != want {
			return nil, "", fmt.Errorf("header field %q, want %q (%w)", s, want, err)
		}
	}
	if n, err := u32(); err != nil || n != 1 {
		return nil, "", fmt.Errorf("key count %d", n)
	}
	pubBlob, err := str()
	if err != nil {
		return nil, "", err
	}
	priv, err := str()
	if err != nil || len(d) != 0 {
		return nil, "", errors.New("trailing data after the private section")
	}
	d = priv
	c1, _ := u32()
	c2, err := u32()
	if err != nil || c1 != c2 {
		return nil, "", errors.New("check integers differ")
	}
	typ, _ := str()
	pub, _ := str()
	sk, _ := str()
	comment, err := str()
	if err != nil || string(typ) != "ssh-ed25519" || len(pub) != ed25519.PublicKeySize || len(sk) != ed25519.PrivateKeySize {
		return nil, "", errors.New("bad ed25519 key fields")
	}
	for i, p := range d { // padding 1, 2, 3, ... to an 8-byte boundary
		if p != byte(i+1) {
			return nil, "", errors.New("bad padding")
		}
	}
	if len(priv)%8 != 0 {
		return nil, "", errors.New("private section not padded to 8 bytes")
	}
	key := ed25519.PrivateKey(sk)
	if !bytes.Equal(key.Public().(ed25519.PublicKey), pub) {
		return nil, "", errors.New("private key doesn't match its public key")
	}
	wantBlob := sshString(nil, []byte("ssh-ed25519"))
	wantBlob = sshString(wantBlob, pub)
	if !bytes.Equal(pubBlob, wantBlob) {
		return nil, "", errors.New("public key blob doesn't match")
	}
	return key, string(comment), nil
}

func TestSSHKeyIsValidOpenSSH(t *testing.T) {
	for seed := range byte(30) {
		files := genOnce(t, GenerateSSHKey, seed)
		if len(files) != 2 {
			t.Fatalf("files = %d, want the key and its .pub", len(files))
		}
		priv, pub := files[0], files[1]
		if !strings.HasPrefix(priv.Path, "id_ed25519_") || pub.Path != priv.Path+".pub" {
			t.Errorf("paths %q, %q", priv.Path, pub.Path)
		}
		if _, denied := autoReadBy(".ssh/" + priv.Path); denied {
			t.Errorf("%s is a name ssh reads automatically", priv.Path)
		}
		if priv.Mode != 0o600 || pub.Mode != 0o644 {
			t.Errorf("modes %v, %v", priv.Mode, pub.Mode)
		}
		if !strings.HasPrefix(string(priv.Content), "-----BEGIN OPENSSH PRIVATE KEY-----\n") {
			t.Error("missing PEM header")
		}
		for _, line := range strings.Split(strings.TrimSpace(string(priv.Content)), "\n") {
			if len(line) > 70 {
				t.Errorf("PEM line longer than ssh-keygen's 70: %d", len(line))
			}
		}
		key, comment, err := parseOpenSSHKey(priv.Content)
		if err != nil {
			t.Fatalf("seed %d: %v\n%s", seed, err, priv.Content)
		}
		fields := strings.Fields(string(pub.Content))
		if len(fields) != 3 || fields[0] != "ssh-ed25519" || fields[2] != comment || !strings.HasSuffix(string(pub.Content), "\n") {
			t.Fatalf(".pub = %q", pub.Content)
		}
		blob, _ := base64.StdEncoding.DecodeString(fields[1])
		want := sshString(sshString(nil, []byte("ssh-ed25519")), key.Public().(ed25519.PublicKey))
		if !bytes.Equal(blob, want) {
			t.Error(".pub doesn't hold the key's public half")
		}
		if !strings.Contains(comment, "@") {
			t.Errorf("comment %q isn't user@host shaped", comment)
		}
	}
}

var envLine = regexp.MustCompile(`^[A-Z][A-Z0-9_]*=[^\s"']+$`)

func TestDotenvIsPlausible(t *testing.T) {
	for seed := range byte(30) {
		files := genOnce(t, GenerateDotenv, seed)
		if len(files) != 1 {
			t.Fatalf("files = %d", len(files))
		}
		f := files[0]
		dir, name, ok := strings.Cut(f.Path, "/")
		if !ok || name != ".env" || dir == "" || strings.Contains(dir, "/") || f.Mode != 0o644 {
			t.Errorf("path %q mode %v", f.Path, f.Mode)
		}
		lines := strings.Split(strings.TrimSuffix(string(f.Content), "\n"), "\n")
		if len(lines) < 6 {
			t.Errorf("only %d variables", len(lines))
		}
		seen := map[string]bool{}
		for _, l := range lines {
			if !envLine.MatchString(l) {
				t.Errorf("not KEY=value: %q", l)
			}
			k, _, _ := strings.Cut(l, "=")
			if seen[k] {
				t.Errorf("variable %s repeated", k)
			}
			seen[k] = true
		}
		if !seen["DATABASE_URL"] {
			t.Error("no DATABASE_URL, the variable every stealer greps for")
		}
	}
}

// File names vary between installs too: a fixed name shared by every
// install would be a fingerprint.
func TestCredentialNamesVary(t *testing.T) {
	for name, g := range map[string]Generator{"aws": GenerateAWSCredentials, "ssh": GenerateSSHKey, "env": GenerateDotenv} {
		names := map[string]bool{}
		for seed := range byte(60) {
			names[genOnce(t, g, seed)[0].Path] = true
		}
		if len(names) < 3 {
			t.Errorf("%s: only %d distinct names over 60 installs: %v", name, len(names), names)
		}
	}
}

func TestCredentialGeneratorsAreInTheCatalog(t *testing.T) {
	want := map[string]bool{"aws-credentials": true, "ssh-key": true, "dotenv": true}
	for _, c := range Catalog() {
		for _, d := range c.Decoys {
			if want[d.Name] && d.Generate == nil {
				t.Errorf("%s has no generator", d.Name)
			}
		}
	}
}
