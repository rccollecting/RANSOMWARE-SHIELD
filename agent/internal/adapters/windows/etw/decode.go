//go:build windows

package etw

import (
	"encoding/binary"
	"unicode/utf16"
)

// reader walks an event's UserData. Reads past the end set bad and return
// zero values, so parsers check bad once at the end instead of every field.
type reader struct {
	b   []byte
	off int
	ptr int // pointer size in bytes: 8 or 4
	bad bool
}

func newReader(r Record) *reader {
	p := 4
	if r.Is64 {
		p = 8
	}
	return &reader{b: r.UserData, ptr: p}
}

func (r *reader) take(n int) []byte {
	if r.bad || n < 0 || r.off+n > len(r.b) {
		r.bad = true
		return nil
	}
	s := r.b[r.off : r.off+n]
	r.off += n
	return s
}

func (r *reader) u32() uint32 {
	if s := r.take(4); s != nil {
		return binary.LittleEndian.Uint32(s)
	}
	return 0
}

func (r *reader) u64() uint64 {
	if s := r.take(8); s != nil {
		return binary.LittleEndian.Uint64(s)
	}
	return 0
}

func (r *reader) pointer() uint64 {
	if r.ptr == 8 {
		return r.u64()
	}
	return uint64(r.u32())
}

func (r *reader) skipPointers(n int) { r.take(n * r.ptr) }

// wstring reads a NUL-terminated UTF-16LE string.
func (r *reader) wstring() string {
	if r.bad {
		return ""
	}
	var u []uint16
	for r.off+2 <= len(r.b) {
		c := binary.LittleEndian.Uint16(r.b[r.off:])
		r.off += 2
		if c == 0 {
			return string(utf16.Decode(u))
		}
		u = append(u, c)
	}
	r.bad = true
	return ""
}

// astring reads a NUL-terminated single-byte string (legacy event versions).
func (r *reader) astring() string {
	if r.bad {
		return ""
	}
	for i := r.off; i < len(r.b); i++ {
		if r.b[i] == 0 {
			s := string(r.b[r.off:i])
			r.off = i + 1
			return s
		}
	}
	r.bad = true
	return ""
}
