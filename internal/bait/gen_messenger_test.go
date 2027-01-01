package bait

import (
	"bytes"
	"crypto/md5" //nolint:gosec // Telegram's own checksum
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"hash/crc32"
	"path"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

func byPath(t *testing.T, files []File) map[string]File {
	t.Helper()
	m := map[string]File{}
	for _, f := range files {
		m[f.Path] = f
	}
	return m
}

// levelRecords reads a LevelDB log file (doc/log_format.md): every record
// must be whole, in the first 32 KB block, with the right checksum.
func levelRecords(t *testing.T, b []byte) [][]byte {
	t.Helper()
	if len(b) > 32<<10 {
		t.Fatalf("%d bytes: needs fragments", len(b))
	}
	var out [][]byte
	for len(b) > 0 {
		n := int(binary.LittleEndian.Uint16(b[4:]))
		if b[6] != 1 {
			t.Fatalf("record type %d, want FULL", b[6])
		}
		crc := crc32.Checksum(b[6:7+n], crc32.MakeTable(crc32.Castagnoli))
		if masked := (crc>>15 | crc<<17) + 0xa282ead8; masked != binary.LittleEndian.Uint32(b) {
			t.Fatalf("checksum %#x, want %#x", binary.LittleEndian.Uint32(b), masked)
		}
		out = append(out, b[7:7+n])
		b = b[7+n:]
	}
	return out
}

// uvar takes a varint off b.
func uvar(t *testing.T, b *[]byte) uint64 {
	t.Helper()
	v, n := binary.Uvarint(*b)
	if n <= 0 {
		t.Fatal("bad varint")
	}
	*b = (*b)[n:]
	return v
}

// levelSlice takes a length-prefixed string off b.
func levelSlice(t *testing.T, b *[]byte) string {
	t.Helper()
	n := uvar(t, b)
	s := string((*b)[:n])
	*b = (*b)[n:]
	return s
}

// levelDB opens a database as LevelDB does: CURRENT names the manifest, the
// manifest names the log, and the log holds the entries.
func levelDB(t *testing.T, files map[string]File, dir string) map[string]string {
	t.Helper()
	manifest, ok := strings.CutSuffix(string(files[dir+"/CURRENT"].Content), "\n")
	if !ok || !regexp.MustCompile(`^MANIFEST-\d{6}$`).MatchString(manifest) || files[dir+"/"+manifest].Content == nil {
		t.Fatalf("CURRENT says %q", manifest)
	}
	edit := map[uint64]uint64{}
	for i, rec := range levelRecords(t, files[dir+"/"+manifest].Content) {
		for len(rec) > 0 {
			switch tag := uvar(t, &rec); tag {
			case 1:
				if c := levelSlice(t, &rec); c != "leveldb.BytewiseComparator" || i != 0 {
					t.Errorf("comparator %q in record %d", c, i)
				}
				edit[1] = 1
			case 2, 3, 4, 9:
				edit[tag] = uvar(t, &rec)
			default:
				t.Fatalf("manifest tag %d", tag)
			}
		}
	}
	if len(edit) != 5 || edit[9] != 0 {
		t.Fatalf("manifest %v", edit)
	}
	number, err := strconv.ParseUint(strings.TrimPrefix(manifest, "MANIFEST-"), 10, 64)
	if err != nil || edit[3] <= edit[2] || edit[3] <= number || edit[2] == number {
		t.Errorf("manifest %d, log %d, next file %d", number, edit[2], edit[3])
	}
	log, ok := files[fmt.Sprintf("%s/%06d.log", dir, edit[2])]
	if !ok {
		t.Fatalf("no log %d", edit[2])
	}
	out := map[string]string{}
	seq := edit[4]
	for _, rec := range levelRecords(t, log.Content) {
		if got := binary.LittleEndian.Uint64(rec); got != seq+1 {
			t.Errorf("batch starts at %d after %d", got, seq)
		}
		n := binary.LittleEndian.Uint32(rec[8:])
		rec = rec[12:]
		for range n {
			if rec[0] != 1 {
				t.Fatalf("entry type %d", rec[0])
			}
			rec = rec[1:]
			k := levelSlice(t, &rec)
			out[k] = levelSlice(t, &rec)
		}
		if len(rec) != 0 {
			t.Errorf("%d bytes after the batch", len(rec))
		}
		seq += uint64(n)
	}
	return out
}

// TestDiscordSession checks against LevelDB's formats and Chromium's
// local_storage_leveldb.h.
func TestDiscordSession(t *testing.T) {
	const dir, origin = "Local Storage/leveldb", "https://discord.com"
	token := regexp.MustCompile(`^dQw4w9WgXcQ:([A-Za-z0-9+/]+=*)$`)
	for seed := range byte(20) {
		files := byPath(t, genOnce(t, GenerateDiscordSession, seed))
		if len(files) != 4 {
			t.Errorf("%d files", len(files))
		}
		for p, f := range files {
			if f.Mode != 0o600 || (path.Dir(p) != dir && p != "settings.json") {
				t.Errorf("%s %v", p, f.Mode)
			}
		}
		db := levelDB(t, files, dir)
		if db["VERSION"] != "1" {
			t.Errorf("VERSION %q", db["VERSION"])
		}
		size := 0
		item := func(key string, v any) {
			t.Helper()
			k := "_" + origin + "\x00\x01" + key
			s, ok := db[k]
			if !ok || s[0] != 1 { // 1: Latin-1
				t.Fatalf("%s: %q", key, s)
			}
			size += len(key) + 1 + len(s)
			if err := json.Unmarshal([]byte(s[1:]), v); err != nil {
				t.Errorf("%s: %v", key, err)
			}
		}
		var tok, user, email string
		var all map[string]string
		item("token", &tok)
		item("tokens", &all)
		item("user_id_cache", &user)
		item("email_cache", &email)
		if len(db) != 6 {
			t.Errorf("%d entries", len(db))
		}
		if len(all) != 1 || all[user] != tok || !strings.Contains(email, "@") {
			t.Errorf("user %q, email %q, tokens %v", user, email, all)
		}
		m := token.FindStringSubmatch(tok)
		if m == nil {
			t.Fatalf("token %q", tok)
		}
		// Electron's safeStorage: a version and AES-CBC blocks.
		if c, err := base64.StdEncoding.DecodeString(m[1]); err != nil || !bytes.HasPrefix(c, []byte("v10")) || (len(c)-3)%16 != 0 || len(c) < 3+64 {
			t.Errorf("ciphertext of %d bytes, %v", len(c), err)
		}
		// A user's ID holds the time the account was made.
		id, err := strconv.ParseInt(user, 10, 64)
		made := time.UnixMilli(id>>22 + 1420070400000)
		if err != nil || made.Year() < 2015 || made.After(testNow.Add(-MinAge)) {
			t.Errorf("user %s made at %v", user, made)
		}
		meta := []byte(db["META:"+origin])
		if f := uvar(t, &meta); f != 1<<3 {
			t.Errorf("meta field %d", f)
		}
		log := time.Time{}
		for p, f := range files {
			if strings.HasSuffix(p, ".log") {
				log = f.ModTime
			}
		}
		if at := uvar(t, &meta); at != uint64(chromeTime(log)) { //nolint:gosec // after 1601
			t.Errorf("last modified %d, the log at %v", at, log)
		}
		if f, n := uvar(t, &meta), uvar(t, &meta); f != 2<<3 || n != uint64(size) || len(meta) != 0 { //nolint:gosec // a small size
			t.Errorf("meta field %d: %d bytes, want %d", f, n, size)
		}
		var settings struct {
			Bounds struct{ Width, Height int } `json:"WINDOW_BOUNDS"`
		}
		if err := json.Unmarshal(files["settings.json"].Content, &settings); err != nil || settings.Bounds.Width < 800 || settings.Bounds.Height < 500 {
			t.Errorf("settings %v: %+v", err, settings)
		}
	}
}

// tdf reads a Telegram file as ReadFile in storage_file_utilities.cpp does,
// and returns its version and blobs. A nil blob was written as null.
func tdf(t *testing.T, f File) (version uint32, blobs [][]byte) {
	t.Helper()
	b := f.Content
	if !bytes.HasPrefix(b, []byte("TDF$")) || len(b) < 24 {
		t.Fatalf("%s: not a TDF file", f.Path)
	}
	head, body, sum := b[4:8], b[8:len(b)-16], b[len(b)-16:]
	h := md5.New() //nolint:gosec // Telegram's own checksum
	_, _ = h.Write(body)
	_, _ = h.Write(binary.LittleEndian.AppendUint32(nil, uint32(len(body)))) //nolint:gosec // small
	_, _ = h.Write(head)
	_, _ = h.Write([]byte("TDF$"))
	if !bytes.Equal(h.Sum(nil), sum) {
		t.Errorf("%s: wrong checksum", f.Path)
	}
	for len(body) > 0 {
		n := binary.BigEndian.Uint32(body)
		body = body[4:]
		if n == 0xffffffff {
			blobs = append(blobs, nil)
			continue
		}
		blobs = append(blobs, body[:n])
		body = body[n:]
	}
	return binary.LittleEndian.Uint32(head), blobs
}

func TestTelegramSession(t *testing.T) {
	// ComputeDataNameKey and ToFilePart: the first half of md5("data"), each
	// byte's low digit first.
	sum := md5.Sum([]byte("data")) //nolint:gosec // as Telegram does
	account := ""
	for _, c := range strings.ToUpper(hex.EncodeToString(sum[:8])) {
		account += string(c)
	}
	swapped := []byte(account)
	for i := 0; i < len(swapped); i += 2 {
		swapped[i], swapped[i+1] = swapped[i+1], swapped[i]
	}
	account = string(swapped)

	versions := map[uint32]bool{}
	for seed := range byte(30) {
		files := byPath(t, genOnce(t, GenerateTelegramSession, seed))
		var version uint32
		for name, sizes := range map[string][]int{
			"tdata/key_datas":            {32, 288, 32}, // salt, wrapped key, account list
			"tdata/settingss":            {32, 0},
			"tdata/" + account + "s":     {0},
			"tdata/" + account + "/maps": {-1, -1, 0},
		} {
			f, ok := files[name]
			if !ok || f.Mode != 0o644 {
				t.Fatalf("%s: there %t, mode %v", name, ok, f.Mode)
			}
			v, blobs := tdf(t, f)
			if version == 0 {
				version = v
			}
			if v != version || len(blobs) != len(sizes) {
				t.Fatalf("%s: version %d, another has %d; %d blobs", name, v, version, len(blobs))
			}
			for i, want := range sizes {
				switch n := len(blobs[i]); {
				case want == -1:
					if blobs[i] != nil {
						t.Errorf("%s: blob %d isn't null", name, i)
					}
				case want > 0 && n != want:
					t.Errorf("%s: blob %d has %d bytes, want %d", name, i, n, want)
				case want == 0 && (n < 48 || n%16 != 0): // 16 of key, then AES blocks
					t.Errorf("%s: blob %d has %d bytes", name, i, n)
				}
			}
			if released := telegramReleased(t, version); f.ModTime.Before(released) {
				t.Errorf("%s written %v by %d, released %v", name, f.ModTime, version, released)
			}
		}
		if len(files) != 4 {
			t.Errorf("%d files", len(files))
		}
		versions[version] = true
	}
	if len(versions) < 5 {
		t.Errorf("only versions %v in 30", versions)
	}
}

func telegramReleased(t *testing.T, version uint32) time.Time {
	t.Helper()
	for _, v := range telegramVersions {
		if v.number == version {
			at, err := time.Parse(time.DateOnly, v.released)
			if err != nil {
				t.Fatal(err)
			}
			return at
		}
	}
	t.Fatalf("no version %d", version)
	return time.Time{}
}

func TestTelegramVersions(t *testing.T) {
	for i, v := range telegramVersions {
		// 7.5 writes its key file in a new layout.
		if v.number < 5_000_000 || v.number >= 7_005_000 {
			t.Errorf("version %d", v.number)
		}
		if i > 0 && (v.number <= telegramVersions[i-1].number || v.released <= telegramVersions[i-1].released) {
			t.Errorf("%v isn't after %v", v, telegramVersions[i-1])
		}
	}
	first := telegramReleased(t, telegramVersions[0].number)
	if testNow.Sub(first) < MaxAge {
		t.Errorf("no version for the oldest files: the first is of %v", first)
	}
}
