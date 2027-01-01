package bait

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/csv"
	"encoding/hex"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"time"
)

// Document decoys (#150): files that stealers collect by type.

// GeneratePasswordExport produces the file Chrome saves when someone exports
// their passwords, under the name Chrome suggests.
func GeneratePasswordExport(r *rand.Rand, now time.Time) ([]File, error) {
	sites := []string{
		"accounts.google.com", "www.amazon.com", "github.com", "www.netflix.com", "www.paypal.com", "www.facebook.com",
		"www.linkedin.com", "www.dropbox.com", "login.live.com", "www.reddit.com", "secure.booking.com", "www.airbnb.com",
		"accounts.spotify.com", "www.ebay.com", "zoom.us", "id.atlassian.com", "www.coinbase.com", "www.instagram.com",
	}
	first := pick(r, []string{"alex", "sam", "jordan", "chris", "taylor", "morgan", "jamie", "casey"})
	nick := first + randString(r, digits, 4)
	email := first + "." + randString(r, lowerAlnum, 7) + "@" + pick(r, []string{"gmail.com", "icloud.com", "outlook.com"})
	word := pick(r, []string{"Sunshine", "Dragonfly", "Liverpool", "Chocolate", "Butterfly", "Mountain", "Blueberry"})

	r.Shuffle(len(sites), func(i, j int) { sites[i], sites[j] = sites[j], sites[i] })
	rows := make([][]string, 8+r.IntN(len(sites)-8+1))
	for i := range rows {
		user := email
		if r.IntN(4) == 0 {
			user = nick
		}
		// People reuse a word with small changes, or let Chrome choose.
		password := randString(r, alnum, 15)
		if r.IntN(2) == 0 {
			password = word + randString(r, digits, 2+r.IntN(3)) + pick(r, []string{"", "!", "?", "#", ",", `"`})
		}
		rows[i] = []string{sites[i], "https://" + sites[i] + "/", user, password, ""}
	}
	slices.SortFunc(rows, slices.Compare[[]string])

	var b bytes.Buffer
	w := csv.NewWriter(&b)
	if err := w.WriteAll(append([][]string{{"name", "url", "username", "password", "note"}}, rows...)); err != nil {
		return nil, fmt.Errorf("password export: %w", err)
	}
	return []File{{Path: "Chrome Passwords.csv", Content: b.Bytes(), Mode: 0o600, ModTime: Backdate(r, now, MinAge, MaxAge)}}, nil
}

// GenerateRecoveryCodes produces the file GitHub offers for download when
// someone turns on two-factor authentication.
func GenerateRecoveryCodes(r *rand.Rand, now time.Time) ([]File, error) {
	var b strings.Builder
	for range 16 {
		b.WriteString(randString(r, hexChars, 5) + "-" + randString(r, hexChars, 5) + "\n")
	}
	return []File{{Path: "github-recovery-codes.txt", Content: []byte(b.String()), Mode: 0o644, ModTime: Backdate(r, now, MinAge, MaxAge)}}, nil
}

// kdbxField appends one field of a KDBX 4 header.
func kdbxField(b []byte, id byte, data []byte) []byte {
	b = append(b, id)
	b = binary.LittleEndian.AppendUint32(b, uint32(len(data))) //nolint:gosec // lengths here are tiny
	return append(b, data...)
}

// kdbxParam appends one entry of a KeePass variant map.
func kdbxParam(b []byte, typ byte, name string, data []byte) []byte {
	b = kdbxField(b, typ, []byte(name))
	b = binary.LittleEndian.AppendUint32(b, uint32(len(data))) //nolint:gosec // lengths here are tiny
	return append(b, data...)
}

// GenerateKeePass produces a KeePass database as KeePassXC writes one. What
// can be read without the password is right: the header, its hash and the
// block sizes. The rest is random, so no password opens it.
func GenerateKeePass(r *rand.Rand, now time.Time) ([]File, error) {
	const (
		typeUint32, typeUint64, typeBytes = 0x04, 0x05, 0x42

		fieldEnd, fieldCipher, fieldCompression, fieldSeed, fieldIV, fieldKDF = 0, 2, 3, 4, 7, 11
	)
	le := binary.LittleEndian
	aes256, err := hex.DecodeString("31c1f2e6bf714350be5805216afc5aff")
	if err != nil {
		return nil, fmt.Errorf("cipher ID: %w", err)
	}
	argon2d, err := hex.DecodeString("ef636ddf8c29444b91f7a9a403e30a0c")
	if err != nil {
		return nil, fmt.Errorf("key derivation ID: %w", err)
	}

	// KeePassXC's defaults: 64 MiB, 4 threads, and as many rounds as take
	// this Mac a second.
	kdf := le.AppendUint16(nil, 0x0100)
	kdf = kdbxParam(kdf, typeBytes, "$UUID", argon2d)
	kdf = kdbxParam(kdf, typeUint64, "I", le.AppendUint64(nil, 12+r.Uint64N(30)))
	kdf = kdbxParam(kdf, typeUint64, "M", le.AppendUint64(nil, 64<<20))
	kdf = kdbxParam(kdf, typeUint32, "P", le.AppendUint32(nil, 4))
	kdf = kdbxParam(kdf, typeBytes, "S", randBytes(r, 32))
	kdf = kdbxParam(kdf, typeUint32, "V", le.AppendUint32(nil, 0x13))
	kdf = append(kdf, 0)

	b := le.AppendUint32(nil, 0x9AA2D903)
	b = le.AppendUint32(b, 0xB54BFB67)
	b = le.AppendUint32(b, 0x00040000) // version 4.0
	b = kdbxField(b, fieldCipher, aes256)
	b = kdbxField(b, fieldCompression, le.AppendUint32(nil, 1)) // gzip
	b = kdbxField(b, fieldSeed, randBytes(r, 32))
	b = kdbxField(b, fieldIV, randBytes(r, 16))
	b = kdbxField(b, fieldKDF, kdf)
	b = kdbxField(b, fieldEnd, []byte("\r\n\r\n"))
	sum := sha256.Sum256(b)
	b = append(b, sum[:]...)
	b = append(b, randBytes(r, 32)...) // the header's HMAC

	// One block of ciphertext, then an empty one, each after its HMAC. A few
	// dozen entries compress to a few kilobytes.
	size := 16 * (150 + r.IntN(600))
	b = append(b, randBytes(r, 32)...)
	b = le.AppendUint32(b, uint32(size)) //nolint:gosec // at most 12 KB
	b = append(b, randBytes(r, size)...)
	b = append(b, randBytes(r, 32)...)
	b = le.AppendUint32(b, 0)

	return []File{{Path: "Passwords.kdbx", Content: b, Mode: 0o600, ModTime: Backdate(r, now, MinAge, MaxAge)}}, nil
}
