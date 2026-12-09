package app

import (
	"crypto/ed25519"
	"encoding/base32"
	"encoding/binary"
)

// NATS nkey encoding, done here so the agent needs no NATS dependency to
// enroll. Layout: prefix bytes, 32 raw bytes, CRC16 (XMODEM) little endian,
// base32 without padding.
const (
	nkeyPrefixSeed = 18 << 3 // 'S'
	nkeyPrefixUser = 20 << 3 // 'U'
)

var nkeyB32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// EncodeNKeySeed encodes a 32 byte ed25519 seed as a NATS user seed ("SU...").
func EncodeNKeySeed(seed []byte) string {
	raw := []byte{nkeyPrefixSeed | nkeyPrefixUser>>5, (nkeyPrefixUser & 31) << 3}
	return nkeyWithCRC(append(raw, seed...))
}

// EncodeNKeyPublic encodes an ed25519 public key as a NATS user public key
// ("U...").
func EncodeNKeyPublic(pub ed25519.PublicKey) string {
	return nkeyWithCRC(append([]byte{nkeyPrefixUser}, pub...))
}

// NKeyChecksumOK reports whether s decodes and its CRC16 matches.
func NKeyChecksumOK(s string) bool {
	raw, err := nkeyB32.DecodeString(s)
	if err != nil || len(raw) < 3 {
		return false
	}
	body, sum := raw[:len(raw)-2], binary.LittleEndian.Uint16(raw[len(raw)-2:])
	return crc16(body) == sum
}

func nkeyWithCRC(body []byte) string {
	out := binary.LittleEndian.AppendUint16(body, crc16(body))
	return nkeyB32.EncodeToString(out)
}

func crc16(data []byte) uint16 {
	var crc uint16
	for _, b := range data {
		crc ^= uint16(b) << 8
		for range 8 {
			if crc&0x8000 != 0 {
				crc = crc<<1 ^ 0x1021
			} else {
				crc <<= 1
			}
		}
	}
	return crc
}
