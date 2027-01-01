package bait

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/csv"
	"encoding/hex"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/Mmolokii/trapline/internal/config"
)

// one returns the only file of a decoy, and checks its name and mode.
func one(t *testing.T, g Generator, seed byte, name string, mode uint32) []byte {
	t.Helper()
	files := genOnce(t, g, seed)
	if len(files) != 1 || files[0].Path != name || uint32(files[0].Mode) != mode {
		t.Fatalf("%d files, first %q %v", len(files), files[0].Path, files[0].Mode)
	}
	return files[0].Content
}

// TestPasswordExport checks against Chromium's password_csv_writer.cc,
// csv_writer.cc and password_manager_exporter.cc.
func TestPasswordExport(t *testing.T) {
	quoted := 0
	for seed := range byte(30) {
		b := one(t, GeneratePasswordExport, seed, "Chrome Passwords.csv", 0o600)
		if bytes.Contains(b, []byte("\r")) || !bytes.HasSuffix(b, []byte("\n")) {
			t.Error("lines must end in a bare newline")
		}
		rows, err := csv.NewReader(bytes.NewReader(b)).ReadAll()
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(rows[0], []string{"name", "url", "username", "password", "note"}) {
			t.Errorf("header %v", rows[0])
		}
		rows = rows[1:]
		if len(rows) < 8 || !slices.IsSortedFunc(rows, slices.Compare[[]string]) {
			t.Errorf("%d rows, sorted or not: %v", len(rows), rows)
		}
		seen := map[string]bool{}
		for _, r := range rows {
			if r[1] != "https://"+r[0]+"/" || r[2] == "" || len(r[3]) < 8 {
				t.Errorf("row %v", r)
			}
			if seen[r[0]] {
				t.Errorf("%s twice", r[0])
			}
			seen[r[0]] = true
		}
		// Chrome quotes only fields that need it.
		for _, f := range strings.FieldsFunc(string(b), func(c rune) bool { return c == '\n' }) {
			if strings.Contains(f, `"`) {
				quoted++
			}
		}
	}
	if quoted == 0 {
		t.Error("no password with a comma or quote in 30 exports: quoting isn't tested")
	}
}

func TestRecoveryCodes(t *testing.T) {
	format := regexp.MustCompile(`^([0-9a-f]{5}-[0-9a-f]{5}\n){16}$`)
	for seed := range byte(10) {
		b := one(t, GenerateRecoveryCodes, seed, "github-recovery-codes.txt", 0o644)
		if !format.Match(b) {
			t.Errorf("%q", b)
		}
		codes := strings.Fields(string(b))
		slices.Sort(codes)
		if len(slices.Compact(codes)) != 16 {
			t.Error("a code twice")
		}
	}
}

// TestKeePassDatabase reads the file as KeePassXC does before it asks for the
// password (Kdbx4Reader.cpp, KeePass2.h), and checks it says what KeePassXC's
// own writer says for a new database.
func TestKeePassDatabase(t *testing.T) {
	sizes := map[int]bool{}
	for seed := range byte(20) {
		b := one(t, GenerateKeePass, seed, "Passwords.kdbx", 0o600)
		sizes[len(b)] = true
		le := binary.LittleEndian
		if le.Uint32(b) != 0x9AA2D903 || le.Uint32(b[4:]) != 0xB54BFB67 || le.Uint32(b[8:]) != 0x00040000 {
			t.Fatalf("magic % x", b[:12])
		}
		p := 12
		var ids []byte
		fields := map[byte][]byte{}
		for {
			id, n := b[p], int(le.Uint32(b[p+1:]))
			ids = append(ids, id)
			fields[id] = b[p+5 : p+5+n]
			p += 5 + n
			if id == 0 {
				break
			}
		}
		if !bytes.Equal(ids, []byte{2, 3, 4, 7, 11, 0}) {
			t.Errorf("fields %v", ids)
		}
		if got := hex.EncodeToString(fields[2]); got != "31c1f2e6bf714350be5805216afc5aff" {
			t.Errorf("cipher %s, want AES-256", got)
		}
		if le.Uint32(fields[3]) != 1 || len(fields[3]) != 4 || len(fields[4]) != 32 || len(fields[7]) != 16 || string(fields[0]) != "\r\n\r\n" {
			t.Errorf("fields %x", fields)
		}
		checkKDF(t, fields[11])

		sum := sha256.Sum256(b[:p])
		if !bytes.Equal(b[p:p+32], sum[:]) {
			t.Error("the header's hash is wrong: KeePass would call the file corrupt")
		}
		if bytes.Equal(b[p+32:p+64], make([]byte, 32)) {
			t.Error("empty header HMAC")
		}
		p += 64
		n := int(le.Uint32(b[p+32:]))
		if n < 1024 || n > 1<<20 || n%16 != 0 {
			t.Errorf("first block: %d bytes", n)
		}
		p += 36 + n
		if len(b) != p+36 || le.Uint32(b[p+32:]) != 0 {
			t.Errorf("%d bytes after the first block, want an empty last block of 36", len(b)-p)
		}
	}
	if len(sizes) < 10 {
		t.Errorf("only %d sizes in 20 databases", len(sizes))
	}
}

// checkKDF reads the key derivation settings, a KeePass "variant map".
func checkKDF(t *testing.T, m []byte) {
	t.Helper()
	le := binary.LittleEndian
	if le.Uint16(m) != 0x0100 {
		t.Fatalf("map version % x", m[:2])
	}
	p, names := 2, ""
	vals, types := map[string][]byte{}, map[string]byte{}
	for m[p] != 0 {
		typ, n := m[p], int(le.Uint32(m[p+1:]))
		name := string(m[p+5 : p+5+n])
		p += 5 + n
		l := int(le.Uint32(m[p:]))
		vals[name], types[name] = m[p+4:p+4+l], typ
		p += 4 + l
		names += name + " "
	}
	if p != len(m)-1 || names != "$UUID I M P S V " {
		t.Fatalf("keys %q, %d bytes left", names, len(m)-1-p)
	}
	for name, want := range map[string]struct {
		typ byte
		n   int
	}{"$UUID": {0x42, 16}, "I": {5, 8}, "M": {5, 8}, "P": {4, 4}, "S": {0x42, 32}, "V": {4, 4}} {
		if types[name] != want.typ || len(vals[name]) != want.n {
			t.Errorf("%s: type %#x, %d bytes", name, types[name], len(vals[name]))
		}
	}
	if hex.EncodeToString(vals["$UUID"]) != "ef636ddf8c29444b91f7a9a403e30a0c" {
		t.Error("not Argon2d")
	}
	if i := le.Uint64(vals["I"]); i < 2 || i > 100 || le.Uint64(vals["M"]) != 64<<20 || le.Uint32(vals["P"]) != 4 || le.Uint32(vals["V"]) != 0x13 {
		t.Errorf("%x", vals)
	}
}

// TestDocumentsPlacement: people see these files and open them, so they never
// freeze anything; and iCloud may sync ~/Desktop and ~/Documents.
func TestDocumentsPlacement(t *testing.T) {
	for _, c := range Catalog() {
		if c.Name != config.CategoryDocuments {
			continue
		}
		if c.Severity != SeverityAlert || len(c.Decoys) != 3 {
			t.Errorf("severity %s, %d decoys", c.Severity, len(c.Decoys))
		}
		for _, d := range c.Decoys {
			if !slices.Equal(d.Roots, []string{"Downloads"}) || !d.RootMustExist {
				t.Errorf("%s: roots %v, must exist %t", d.Name, d.Roots, d.RootMustExist)
			}
		}
		return
	}
	t.Error("no documents category")
}
