package bait

import (
	"crypto/md5" //nolint:gosec // G501: Telegram's own file checksum
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"math/rand/v2"
	"strconv"
	"time"
)

// Messenger decoys (#154): the files stealers copy to take over an account.

// levelRecord wraps data as one record of a LevelDB log file
// (doc/log_format.md). All records of a file must fit in 32 KB.
func levelRecord(data []byte) []byte {
	body := append([]byte{1}, data...) // 1: a whole record
	crc := crc32.Checksum(body, crc32.MakeTable(crc32.Castagnoli))
	b := binary.LittleEndian.AppendUint32(nil, (crc>>15|crc<<17)+0xa282ead8)
	b = binary.LittleEndian.AppendUint16(b, uint16(len(data))) //nolint:gosec // G115: see above
	return append(b, body...)
}

func levelString(b []byte, s string) []byte {
	return append(binary.AppendUvarint(b, uint64(len(s))), s...)
}

// levelBatch is one write of several entries (db/write_batch.cc).
func levelBatch(seq uint64, entries [][2]string) []byte {
	b := binary.LittleEndian.AppendUint64(nil, seq)
	b = binary.LittleEndian.AppendUint32(b, uint32(len(entries))) //nolint:gosec // G115: a handful
	for _, e := range entries {
		b = append(b, 1) // a value, not a deletion
		b = levelString(levelString(b, e[0]), e[1])
	}
	return levelRecord(b)
}

// levelFiles is a LevelDB in dir, opened and last written at these times,
// with every batch still in its log.
func levelFiles(r *rand.Rand, dir string, opened, written time.Time, batches ...[][2]string) []File {
	// File numbers and the sequence grow for as long as the app is used.
	manifest := 2000 + r.Uint64N(200_000)
	seq := manifest*20 + r.Uint64N(10_000)
	edit := binary.AppendUvarint([]byte{2}, manifest+1)      // the log's number
	edit = append(edit, 9, 0)                                // no earlier log
	edit = binary.AppendUvarint(append(edit, 3), manifest+2) // the next file's number
	edit = binary.AppendUvarint(append(edit, 4), seq)        // the last sequence before the log
	versions := append(levelRecord(levelString([]byte{1}, "leveldb.BytewiseComparator")), levelRecord(edit)...)

	var log []byte
	for _, b := range batches {
		log = append(log, levelBatch(seq+1, b)...)
		seq += uint64(len(b))
	}
	after := func(ms int) time.Time {
		return opened.Add(time.Duration(ms)*time.Millisecond + time.Duration(r.IntN(1_000_000)))
	}
	return []File{
		{Path: dir + "CURRENT", Content: fmt.Appendf(nil, "MANIFEST-%06d\n", manifest), Mode: 0o600, ModTime: after(3)},
		{Path: dir + fmt.Sprintf("MANIFEST-%06d", manifest), Content: versions, Mode: 0o600, ModTime: after(1)},
		{Path: dir + fmt.Sprintf("%06d.log", manifest+1), Content: log, Mode: 0o600, ModTime: written},
	}
}

// GenerateDiscordSession produces what holds a Discord login: the app's local
// storage, a LevelDB with the account's token. The app encrypts the token with
// a key from the login keychain; here it's random and decrypts to nothing.
//
// Known gaps: LevelDB's LOCK file is empty, and an empty file can't carry
// install-unique content; its LOG names the home folder, which a generator
// doesn't know. Neither is created, nor are the app's other files.
func GenerateDiscordSession(r *rand.Rand, now time.Time) ([]File, error) {
	const dir, origin = "Local Storage/leveldb/", "https://discord.com"
	closed := Backdate(r, now, MinAge, MaxAge-time.Hour)
	opened := closed.Add(-time.Minute - time.Duration(r.Int64N(int64(50*time.Minute))))

	// An account's ID is the time it was made, in ms since 2015, and 22 bits.
	made := between(r, time.Date(2016, 1, 1, 0, 0, 0, 0, time.UTC), opened.AddDate(0, -1, 0))
	user := strconv.FormatInt((made.UnixMilli()-1420070400000)<<22|r.Int64N(1<<22), 10)
	token := "dQw4w9WgXcQ:" + base64.StdEncoding.EncodeToString(append([]byte("v10"), randBytes(r, 80)...))

	size := 0
	var entries [][2]string
	for _, kv := range [][2]string{
		{"email_cache", strconv.Quote(newIdentity(r).email)},
		{"token", strconv.Quote(token)},
		{"tokens", fmt.Sprintf("{%q:%q}", user, token)},
		{"user_id_cache", strconv.Quote(user)},
	} {
		// The 1 before each says it's Latin-1, not UTF-16.
		key, value := "\x01"+kv[0], "\x01"+kv[1]
		size += len(key) + len(value)
		entries = append(entries, [2]string{"_" + origin + "\x00" + key, value})
	}
	meta := binary.AppendUvarint([]byte{1 << 3}, uint64(chromeTime(closed))) //nolint:gosec // G115: after 1601
	meta = binary.AppendUvarint(append(meta, 2<<3), uint64(size))            //nolint:gosec // G115: small
	entries = append(entries, [2]string{"META:" + origin, string(meta)})

	settings := fmt.Sprintf("{\n  \"BACKGROUND_COLOR\": \"#202225\",\n  \"IS_MAXIMIZED\": false,\n  \"IS_MINIMIZED\": false,\n  \"WINDOW_BOUNDS\": {\n    \"x\": %d,\n    \"y\": %d,\n    \"width\": %d,\n    \"height\": %d\n  }\n}",
		r.IntN(600), 25+r.IntN(300), 940+r.IntN(900), 500+r.IntN(600))
	files := levelFiles(r, dir, opened, closed, [][2]string{{"VERSION", "1"}}, entries)
	return append(files,
		File{Path: "settings.json", Content: []byte(settings), Mode: 0o600, ModTime: closed.Add(time.Duration(20+r.IntN(900)) * time.Millisecond)},
	), nil
}

// telegramVersions are some of Telegram Desktop's releases, as its files
// record them, with GitHub's release dates. They stop before 7.5, which
// writes the key file in a new layout.
var telegramVersions = []struct {
	number   uint32
	released string
}{
	{5_006_003, "2024-10-15"},
	{5_008_003, "2024-11-23"},
	{5_010_007, "2025-01-28"},
	{5_012_003, "2025-03-10"},
	{5_014_003, "2025-05-18"},
	{5_016_006, "2025-07-25"},
	{6_001_003, "2025-09-07"},
	{6_002_004, "2025-10-22"},
	{6_003_009, "2025-12-16"},
	{6_005_001, "2026-02-09"},
	{6_007_008, "2026-04-24"},
	{6_009_003, "2026-06-13"},
	{7_000_009, "2026-08-06"},
	{7_002_009, "2026-09-17"},
	{7_004_007, "2026-11-26"},
}

// telegramVersion is the newest listed release on the day at.
func telegramVersion(at time.Time) uint32 {
	v := telegramVersions[0].number
	for _, t := range telegramVersions {
		if t.released < at.UTC().Format(time.DateOnly) {
			v = t.number
		}
	}
	return v
}

// telegramFile lays out blobs as Telegram Desktop's FileWriteDescriptor does
// (storage_file_utilities.cpp). A nil blob is written as Qt's null.
func telegramFile(version uint32, blobs ...[]byte) []byte {
	var body []byte
	for _, b := range blobs {
		n := uint32(len(b)) //nolint:gosec // G115: at most a few KB
		if b == nil {
			n = 0xffffffff
		}
		body = append(binary.BigEndian.AppendUint32(body, n), b...)
	}
	v := binary.LittleEndian.AppendUint32(nil, version)
	sum := md5.New()                                                           //nolint:gosec // G401: the format's checksum
	_, _ = sum.Write(body)                                                     // never fails
	_, _ = sum.Write(binary.LittleEndian.AppendUint32(nil, uint32(len(body)))) //nolint:gosec // G115: as above
	_, _ = sum.Write(v)
	_, _ = sum.Write([]byte("TDF$"))
	return append(append(append([]byte("TDF$"), v...), body...), sum.Sum(nil)...)
}

// GenerateTelegramSession produces Telegram Desktop's tdata with one account
// logged in: the key file, the account's data and map, and the settings. The
// encrypted parts are random, so they open with no passcode.
func GenerateTelegramSession(r *rand.Rand, now time.Time) ([]File, error) {
	// The folder of the first account: made from md5("data").
	const account = "tdata/D877F783D5D3EF8C"
	used := Backdate(r, now, MinAge, MaxAge-time.Hour)
	version := telegramVersion(used)
	// 16 bytes of key, then the padded plain text.
	encrypted := func(blocks int) []byte { return randBytes(r, 16+16*blocks) }
	before := func(d time.Duration) time.Time { return used.Add(-time.Duration(1 + r.Int64N(int64(d)))) }
	return []File{
		{Path: "tdata/key_datas", Content: telegramFile(version, randBytes(r, 32), encrypted(17), encrypted(1)), Mode: 0o644, ModTime: before(time.Minute)},
		{Path: account + "s", Content: telegramFile(version, encrypted(18+r.IntN(200))), Mode: 0o644, ModTime: before(time.Minute)},
		{Path: account + "/maps", Content: telegramFile(version, nil, nil, encrypted(10+r.IntN(60))), Mode: 0o644, ModTime: used},
		{Path: "tdata/settingss", Content: telegramFile(version, randBytes(r, 32), encrypted(40+r.IntN(100))), Mode: 0o644, ModTime: before(time.Minute)},
	}, nil
}
