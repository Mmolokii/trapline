package bait

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"math/big"
	"math/rand/v2"
	"time"
)

// Wallet decoys (#15). Formats come from the apps' open source, read
// 2026-11-30: Exodus's secure-container (src/header.js, metadata.js,
// file.js) and Electrum 4.8.4 (wallet_db.py, json_db.py, keystore.py,
// crypto.py, storage.py). Nothing here decrypts to anything: the ciphertext
// is random bytes of the right length, so there is no key to find.

// Secure-container (.seco) layout: a 224-byte header, a 32-byte checksum, a
// 256-byte metadata block, then the blob with a uint32 big-endian length.
const (
	secoHeaderLen   = 224
	secoMetadataLen = 256
	secoVersionTag  = "seco-v0-scrypt-aes"
	secoCipher      = "aes-256-gcm"
	secoScryptN     = 16384
	secoScryptR     = 8
	secoScryptP     = 1
)

// seco builds a secure container around blobLen random bytes. appName and
// appVersion are left empty, the library's default: what Exodus passes is
// unverified until it's compared with a real install (#18).
func seco(r *rand.Rand, blobLen int) []byte {
	header := make([]byte, secoHeaderLen)
	h := append([]byte("SECO"), 0, 0, 0, 0, 0, 0, 0, 0) // magic, version 0, reserved 0
	h = append(h, byte(len(secoVersionTag)))
	h = append(h, secoVersionTag...)
	h = append(h, 0, 0) // appName, appVersion: empty
	copy(header, h)

	meta := make([]byte, secoMetadataLen)
	m := randBytes(r, 32) // scrypt salt
	m = binary.BigEndian.AppendUint32(m, secoScryptN)
	m = binary.BigEndian.AppendUint32(m, secoScryptR)
	m = binary.BigEndian.AppendUint32(m, secoScryptP)
	cipher := make([]byte, 32) // zero-terminated in a fixed 32-byte field
	copy(cipher, secoCipher)
	m = append(m, cipher...)
	m = append(m, randBytes(r, 12+16+32)...) // blob key: iv, auth tag, encrypted key
	m = append(m, randBytes(r, 12+16)...)    // blob: iv, auth tag
	copy(meta, m)

	blob := randBytes(r, blobLen)
	blobLenBE := binary.BigEndian.AppendUint32(nil, uint32(blobLen)) //nolint:gosec // blobLen is at most a few KiB
	sum := sha256.Sum256(bytes.Join([][]byte{meta, blobLenBE, blob}, nil))

	out := make([]byte, 0, secoHeaderLen+32+secoMetadataLen+4+blobLen)
	out = append(out, header...)
	out = append(out, sum[:]...)
	out = append(out, meta...)
	out = append(out, blobLenBE...)
	return append(out, blob...)
}

// GenerateExodusWallet produces an exodus.wallet folder of secure containers,
// for ~/Library/Application Support/Exodus. The file names are the ones
// stealers collect; the blob sizes are chosen ranges, not measured from a
// real install.
func GenerateExodusWallet(r *rand.Rand, now time.Time) ([]File, error) {
	files := []struct {
		name     string
		min, max int
	}{
		{"seed.seco", 96, 224},
		{"info.seco", 32, 96},
		{"storage.seco", 2048, 12288},
	}
	out := make([]File, 0, len(files))
	for _, f := range files {
		out = append(out, File{
			Path:    "exodus.wallet/" + f.name,
			Content: seco(r, f.min+r.IntN(f.max-f.min+1)),
			Mode:    0o644,
			ModTime: Backdate(r, now, MinAge, MaxAge),
		})
	}
	return out, nil
}

// Electrum constants, from 4.8.4.
const (
	electrumSeedVersion = 74 // wallet_db.py FINAL_SEED_VERSION
	zpubVersion         = 0x04b24746
	receivingAddresses  = 20 // Electrum's default gap limits
	changeAddresses     = 10
)

// electrumPwEncode returns what crypto.pw_encode produces for a plaintext of
// n bytes with a password: base64 of a 16-byte IV and AES-256-CBC ciphertext
// with PKCS7 padding. Here both are random.
func electrumPwEncode(r *rand.Rand, n int) string {
	return base64.StdEncoding.EncodeToString(randBytes(r, 16+(n/16+1)*16))
}

// secp256k1Point returns a random valid compressed secp256k1 public key: a
// random x on the curve. Nobody knows its private key.
func secp256k1Point(r *rand.Rand) []byte {
	p, _ := new(big.Int).SetString("fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f", 16)
	exp := new(big.Int).Rsh(new(big.Int).Add(p, big.NewInt(1)), 2) // (p+1)/4, as p ≡ 3 mod 4
	for {
		x := new(big.Int).SetBytes(randBytes(r, 32))
		if x.Cmp(p) >= 0 {
			continue
		}
		a := new(big.Int).Exp(x, big.NewInt(3), p)
		a.Add(a, big.NewInt(7)).Mod(a, p)
		y := new(big.Int).Exp(a, exp, p)
		if new(big.Int).Exp(y, big.NewInt(2), p).Cmp(a) != 0 {
			continue // x³+7 has no square root: not on the curve
		}
		key := make([]byte, 33)
		key[0] = 0x02
		if y.Bit(0) == 1 {
			key[0] = 0x03
		}
		x.FillBytes(key[1:])
		return key
	}
}

const base58Alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

// base58Check encodes payload with a double-SHA-256 checksum.
func base58Check(payload []byte) string {
	first := sha256.Sum256(payload)
	second := sha256.Sum256(first[:])
	b := append(append([]byte{}, payload...), second[:4]...)
	n := new(big.Int).SetBytes(b)
	var out []byte
	mod := new(big.Int)
	for n.Sign() > 0 {
		n.DivMod(n, big.NewInt(58), mod)
		out = append(out, base58Alphabet[mod.Int64()])
	}
	for _, c := range b {
		if c != 0 {
			break
		}
		out = append(out, '1')
	}
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return string(out)
}

// zpub returns a BIP32 extended public key at m/0h for mainnet p2wpkh, whose
// parent fingerprint is rootFP, as Electrum stores for a segwit seed.
func zpub(r *rand.Rand, rootFP []byte) string {
	b := binary.BigEndian.AppendUint32(nil, zpubVersion)
	b = append(b, 1) // depth
	b = append(b, rootFP...)
	b = binary.BigEndian.AppendUint32(b, 0x80000000) // child 0h
	b = append(b, randBytes(r, 32)...)               // chain code
	b = append(b, secp256k1Point(r)...)
	return base58Check(b)
}

const bech32Charset = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"

func bech32Polymod(values []byte) uint32 {
	gen := [5]uint32{0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3}
	chk := uint32(1)
	for _, v := range values {
		top := chk >> 25
		chk = (chk&0x1ffffff)<<5 ^ uint32(v)
		for i := range 5 {
			if (top>>i)&1 == 1 {
				chk ^= gen[i]
			}
		}
	}
	return chk
}

// segwitV0Address encodes a 20-byte witness program as a mainnet bech32
// (BIP 173) address, bc1q….
func segwitV0Address(program []byte) string {
	data := []byte{0} // witness version 0
	acc, bits := 0, 0
	for _, b := range program {
		acc = acc<<8 | int(b)
		bits += 8
		for bits >= 5 {
			bits -= 5
			data = append(data, byte(acc>>bits&31))
		}
	}
	if bits > 0 {
		data = append(data, byte(acc<<(5-bits)&31))
	}
	hrp := []byte("bc")
	values := make([]byte, 0, 2*len(hrp)+1+len(data)+6)
	for _, c := range hrp {
		values = append(values, c>>5)
	}
	values = append(values, 0)
	for _, c := range hrp {
		values = append(values, c&31)
	}
	values = append(values, data...)
	values = append(values, 0, 0, 0, 0, 0, 0)
	mod := bech32Polymod(values) ^ 1
	out := []byte("bc1")
	for _, d := range data {
		out = append(out, bech32Charset[d])
	}
	for i := range 6 {
		out = append(out, bech32Charset[(mod>>(5*(5-i)))&31])
	}
	return string(out)
}

// GenerateElectrumWallet produces ~/.electrum/wallets/default_wallet: a
// standard segwit wallet with a password-encrypted keystore (the file itself
// isn't encrypted), written as Electrum writes plaintext wallets: JSON,
// sorted keys, four-space indent, mode 0600.
//
// Known gap: the addresses are valid bech32 but not derived from the xpub
// (that needs RIPEMD-160 and EC point arithmetic). An analyst who derives
// them offline can tell; a stealer copying the file can't.
func GenerateElectrumWallet(r *rand.Rand, now time.Time) ([]File, error) {
	rootFP := randBytes(r, 4)
	addrs := func(n int) []string {
		out := make([]string, n)
		for i := range out {
			out[i] = segwitV0Address(randBytes(r, 20))
		}
		return out
	}
	// A BIP39-style 12-word seed is 50 to 100 characters.
	seedLen := 50 + r.IntN(51)
	empty := func() map[string]any { return map[string]any{} }
	wallet := map[string]any{
		"addr_history": empty(),
		"addresses": map[string]any{
			"receiving": addrs(receivingAddresses),
			"change":    addrs(changeAddresses),
		},
		"frozen_coins": empty(),
		"invoices":     empty(),
		"keystore": map[string]any{
			"derivation":       "m/0h",
			"pw_hash_version":  1,
			"root_fingerprint": hexString(rootFP),
			"seed":             electrumPwEncode(r, seedLen),
			"seed_type":        "segwit",
			"type":             "bip32",
			"xprv":             electrumPwEncode(r, 111), // a zprv is 111 characters
			"xpub":             zpub(r, rootFP),
		},
		"labels":                 empty(),
		"payment_requests":       empty(),
		"prevouts_by_scripthash": empty(),
		"seed_version":           electrumSeedVersion,
		"spent_outpoints":        empty(),
		"transactions":           empty(),
		"tx_fees":                empty(),
		"txi":                    empty(),
		"txo":                    empty(),
		"use_encryption":         true,
		"verified_tx3":           empty(),
		"wallet_type":            "standard",
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "    ")
	if err := enc.Encode(wallet); err != nil {
		return nil, err
	}
	content := bytes.TrimSuffix(buf.Bytes(), []byte("\n")) // json.dumps adds no newline
	return []File{{
		Path:    "wallets/default_wallet",
		Content: content,
		Mode:    0o600,
		ModTime: Backdate(r, now, MinAge, MaxAge),
	}}, nil
}

func hexString(b []byte) string {
	out := make([]byte, 0, 2*len(b))
	for _, c := range b {
		out = append(out, hexChars[c>>4], hexChars[c&15])
	}
	return string(out)
}
