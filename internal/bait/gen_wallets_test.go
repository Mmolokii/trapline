package bait

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"math/big"
	"strings"
	"testing"
)

// These decoders are written from the formats' specifications, separately
// from the generators, so a bug in one isn't mirrored in the other.

type secoFile struct {
	versionTag, appName, appVersion string
	salt                            []byte
	n, r, p                         uint32
	cipher                          string
	blob                            []byte
}

// parseSeco decodes a secure container as secure-container's file.js,
// header.js and metadata.js do, failing on anything they would reject.
func parseSeco(t *testing.T, b []byte) secoFile {
	t.Helper()
	if len(b) < 224+32+256+4 {
		t.Fatalf("seco: %d bytes is too short", len(b))
	}
	header, sum, meta := b[:224], b[224:256], b[256:512]
	blobLen := binary.BigEndian.Uint32(b[512:516])
	blob := b[516:]
	if int(blobLen) != len(blob) {
		t.Fatalf("seco: blob length %d, %d bytes follow", blobLen, len(blob))
	}
	if string(header[:4]) != "SECO" {
		t.Fatalf("seco: magic %q", header[:4])
	}
	if v := binary.BigEndian.Uint32(header[4:8]); v != 0 {
		t.Fatalf("seco: version %d", v)
	}
	if v := binary.BigEndian.Uint32(header[8:12]); v != 0 {
		t.Fatalf("seco: reserved %d", v)
	}
	var f secoFile
	rest := header[12:]
	str := func() string {
		n := int(rest[0])
		s := string(rest[1 : 1+n])
		rest = rest[1+n:]
		return s
	}
	f.versionTag, f.appName, f.appVersion = str(), str(), str()
	if !bytes.Equal(rest, make([]byte, len(rest))) {
		t.Fatal("seco: header padding isn't zero")
	}
	want := sha256.Sum256(append(append(append([]byte{}, meta...), b[512:516]...), blob...))
	if !bytes.Equal(sum, want[:]) {
		t.Fatal("seco: checksum doesn't match")
	}
	f.salt = meta[:32]
	f.n = binary.BigEndian.Uint32(meta[32:36])
	f.r = binary.BigEndian.Uint32(meta[36:40])
	f.p = binary.BigEndian.Uint32(meta[40:44])
	c := meta[44:76]
	end := bytes.IndexByte(c, 0)
	if end < 0 {
		t.Fatal("seco: cipher isn't zero-terminated")
	}
	f.cipher = string(c[:end])
	if !bytes.Equal(meta[164:], make([]byte, 256-164)) {
		t.Fatal("seco: metadata padding isn't zero")
	}
	f.blob = blob
	return f
}

func TestExodusWalletIsSecureContainers(t *testing.T) {
	files, err := GenerateExodusWallet(NewRand(), testNow)
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]bool{}
	salts := map[string]string{}
	for _, f := range files {
		names[f.Path] = true
		if f.Mode != 0o644 {
			t.Errorf("%s: mode %v", f.Path, f.Mode)
		}
		s := parseSeco(t, f.Content)
		if s.versionTag != "seco-v0-scrypt-aes" || s.cipher != "aes-256-gcm" {
			t.Errorf("%s: version tag %q, cipher %q", f.Path, s.versionTag, s.cipher)
		}
		if s.n != 16384 || s.r != 8 || s.p != 1 {
			t.Errorf("%s: scrypt n=%d r=%d p=%d, want secure-container's defaults", f.Path, s.n, s.r, s.p)
		}
		if other, dup := salts[string(s.salt)]; dup {
			t.Errorf("%s: same scrypt salt as %s", f.Path, other)
		}
		salts[string(s.salt)] = f.Path
	}
	for _, want := range []string{"exodus.wallet/seed.seco", "exodus.wallet/info.seco", "exodus.wallet/storage.seco"} {
		if !names[want] {
			t.Errorf("missing %s (got %v)", want, names)
		}
	}
	if len(files) != 3 {
		t.Errorf("%d files, want 3", len(files))
	}
}

func TestExodusBlobSizesVary(t *testing.T) {
	sizes := map[int]bool{}
	for range 20 {
		files, err := GenerateExodusWallet(NewRand(), testNow)
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range files {
			if f.Path == "exodus.wallet/storage.seco" {
				sizes[len(f.Content)] = true
			}
		}
	}
	if len(sizes) < 10 {
		t.Errorf("storage.seco took only %d sizes in 20 installs: a fixed size is a fingerprint", len(sizes))
	}
}

// base58CheckDecode decodes and verifies a base58check string.
func base58CheckDecode(t *testing.T, s string) []byte {
	t.Helper()
	const alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
	n := new(big.Int)
	for _, c := range s {
		i := strings.IndexRune(alphabet, c)
		if i < 0 {
			t.Fatalf("base58: %q has %q", s, c)
		}
		n.Mul(n, big.NewInt(58)).Add(n, big.NewInt(int64(i)))
	}
	b := n.Bytes()
	for _, c := range s {
		if c != '1' {
			break
		}
		b = append([]byte{0}, b...)
	}
	if len(b) < 4 {
		t.Fatalf("base58: %q too short", s)
	}
	payload, check := b[:len(b)-4], b[len(b)-4:]
	h1 := sha256.Sum256(payload)
	h2 := sha256.Sum256(h1[:])
	if !bytes.Equal(check, h2[:4]) {
		t.Fatalf("base58: %q checksum doesn't match", s)
	}
	return payload
}

// onSecp256k1 reports whether a compressed key's x is on the curve.
func onSecp256k1(key []byte) bool {
	if len(key) != 33 || (key[0] != 2 && key[0] != 3) {
		return false
	}
	p, _ := new(big.Int).SetString("fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f", 16)
	x := new(big.Int).SetBytes(key[1:])
	if x.Cmp(p) >= 0 {
		return false
	}
	a := new(big.Int).Exp(x, big.NewInt(3), p)
	a.Add(a, big.NewInt(7)).Mod(a, p)
	// Euler's criterion: a is a square mod p iff a^((p-1)/2) == 1.
	e := new(big.Int).Rsh(new(big.Int).Sub(p, big.NewInt(1)), 1)
	return new(big.Int).Exp(a, e, p).Cmp(big.NewInt(1)) == 0
}

// bech32Decode verifies a BIP 173 address and returns its hrp and 5-bit data
// without the checksum.
func bech32Decode(t *testing.T, s string) (string, []byte) {
	t.Helper()
	const charset = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
	i := strings.LastIndexByte(s, '1')
	if i < 1 || len(s)-i < 7 {
		t.Fatalf("bech32: %q has no separator", s)
	}
	hrp := s[:i]
	var data []byte
	for _, c := range s[i+1:] {
		v := strings.IndexRune(charset, c)
		if v < 0 {
			t.Fatalf("bech32: %q has %q", s, c)
		}
		data = append(data, byte(v))
	}
	var values []byte
	for _, c := range []byte(hrp) {
		values = append(values, c>>5)
	}
	values = append(values, 0)
	for _, c := range []byte(hrp) {
		values = append(values, c&31)
	}
	values = append(values, data...)
	gen := []uint32{0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3}
	chk := uint32(1)
	for _, v := range values {
		top := chk >> 25
		chk = (chk&0x1ffffff)<<5 ^ uint32(v)
		for j, g := range gen {
			if (top>>j)&1 == 1 {
				chk ^= g
			}
		}
	}
	if chk != 1 {
		t.Fatalf("bech32: %q checksum doesn't match", s)
	}
	return hrp, data[:len(data)-6]
}

func TestElectrumWalletMatchesTheFormat(t *testing.T) {
	files, err := GenerateElectrumWallet(NewRand(), testNow)
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 1 || files[0].Path != "wallets/default_wallet" || files[0].Mode != 0o600 {
		t.Fatalf("files: %+v", files)
	}
	content := files[0].Content

	// Written as json_db.py writes plaintext wallets: indent=4, sort_keys.
	var raw map[string]any
	if err := json.Unmarshal(content, &raw); err != nil {
		t.Fatal(err)
	}
	var again bytes.Buffer
	enc := json.NewEncoder(&again)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "    ")
	if err := enc.Encode(raw); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(bytes.TrimSuffix(again.Bytes(), []byte("\n")), content) {
		t.Error("not sorted, four-space-indented JSON without a trailing newline")
	}

	var w struct {
		SeedVersion   int    `json:"seed_version"`
		WalletType    string `json:"wallet_type"`
		UseEncryption bool   `json:"use_encryption"`
		Addresses     struct {
			Receiving []string `json:"receiving"`
			Change    []string `json:"change"`
		} `json:"addresses"`
		Keystore struct {
			Type            string `json:"type"`
			Derivation      string `json:"derivation"`
			PwHashVersion   int    `json:"pw_hash_version"`
			RootFingerprint string `json:"root_fingerprint"`
			Seed            string `json:"seed"`
			SeedType        string `json:"seed_type"`
			Xprv            string `json:"xprv"`
			Xpub            string `json:"xpub"`
		} `json:"keystore"`
	}
	dec := json.NewDecoder(bytes.NewReader(content))
	if err := dec.Decode(&w); err != nil {
		t.Fatal(err)
	}
	if w.SeedVersion != 74 || w.WalletType != "standard" || !w.UseEncryption {
		t.Errorf("seed_version %d, wallet_type %q, use_encryption %v", w.SeedVersion, w.WalletType, w.UseEncryption)
	}
	ks := w.Keystore
	if ks.Type != "bip32" || ks.Derivation != "m/0h" || ks.PwHashVersion != 1 || ks.SeedType != "segwit" {
		t.Errorf("keystore: %+v", ks)
	}

	// pw_encode: base64 of a 16-byte IV and whole AES blocks.
	for name, v := range map[string]string{"seed": ks.Seed, "xprv": ks.Xprv} {
		b, err := base64.StdEncoding.DecodeString(v)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if len(b) < 32 || len(b)%16 != 0 {
			t.Errorf("%s: %d bytes isn't an IV plus AES blocks", name, len(b))
		}
		if strings.HasPrefix(v, "zprv") || strings.Contains(v, " ") {
			t.Errorf("%s isn't encrypted: %q", name, v)
		}
	}
	if b, _ := base64.StdEncoding.DecodeString(ks.Xprv); len(b) != 16+112 {
		t.Errorf("xprv ciphertext is %d bytes, want 128 for a 111-character zprv", len(b))
	}

	// xpub: a valid zpub at depth 1, child 0h, whose parent is the root.
	x := base58CheckDecode(t, ks.Xpub)
	if len(x) != 78 {
		t.Fatalf("xpub: %d bytes", len(x))
	}
	if v := binary.BigEndian.Uint32(x[:4]); v != 0x04b24746 {
		t.Errorf("xpub version %#x, want zpub", v)
	}
	if !strings.HasPrefix(ks.Xpub, "zpub") {
		t.Errorf("xpub %q doesn't start with zpub", ks.Xpub)
	}
	if x[4] != 1 || binary.BigEndian.Uint32(x[9:13]) != 0x80000000 {
		t.Errorf("xpub depth %d, child %#x; want 1, 0h", x[4], binary.BigEndian.Uint32(x[9:13]))
	}
	if got := hexString(x[5:9]); got != ks.RootFingerprint || len(ks.RootFingerprint) != 8 {
		t.Errorf("parent fingerprint %s, root_fingerprint %s", got, ks.RootFingerprint)
	}
	if !onSecp256k1(x[45:]) {
		t.Error("xpub key isn't a point on secp256k1")
	}

	// Addresses: 20 receiving and 10 change, valid and distinct bc1q.
	if len(w.Addresses.Receiving) != 20 || len(w.Addresses.Change) != 10 {
		t.Errorf("%d receiving, %d change", len(w.Addresses.Receiving), len(w.Addresses.Change))
	}
	seen := map[string]bool{}
	for _, a := range append(w.Addresses.Receiving, w.Addresses.Change...) {
		hrp, data := bech32Decode(t, a)
		if hrp != "bc" || len(data) == 0 || data[0] != 0 {
			t.Errorf("%s: hrp %q, not witness v0", a, hrp)
		}
		if bits := (len(data) - 1) * 5; bits/8 != 20 {
			t.Errorf("%s: program isn't 20 bytes", a)
		}
		if seen[a] {
			t.Errorf("%s twice", a)
		}
		seen[a] = true
	}
}

func TestSecp256k1PointIsAlwaysOnTheCurve(t *testing.T) {
	r := NewRand()
	for range 200 {
		if k := secp256k1Point(r); !onSecp256k1(k) {
			t.Fatalf("%x isn't on the curve", k)
		}
	}
}

func TestOnSecp256k1RejectsOffCurve(t *testing.T) {
	// About half of all x are off the curve, so some small x must be.
	off := append([]byte{2}, make([]byte, 32)...)
	found := false
	for x := byte(1); x < 50; x++ {
		off[32] = x
		if !onSecp256k1(off) {
			found = true
			break
		}
	}
	if !found {
		t.Fatal("no small x off the curve: the checker accepts everything")
	}
	if onSecp256k1([]byte{4, 1}) {
		t.Error("accepted a malformed key")
	}
}
