package canary

import (
	"encoding/binary"
	"unicode/utf16"
)

// Acciones de FILE_NOTIFY_INFORMATION (ReadDirectoryChangesW).
const (
	ActionAdded          = 1
	ActionRemoved        = 2
	ActionModified       = 3
	ActionRenamedOldName = 4
	ActionRenamedNewName = 5
)

// Notify es una entrada de FILE_NOTIFY_INFORMATION.
type Notify struct {
	Action uint32
	Name   string // relativo a la carpeta vigilada
}

// ParseNotify recorre el buffer que llena ReadDirectoryChangesW:
// {NextEntryOffset, Action, FileNameLength (bytes), FileName[] UTF-16}.
func ParseNotify(buf []byte) []Notify {
	var out []Notify
	off := 0
	for off+12 <= len(buf) {
		next := int(binary.LittleEndian.Uint32(buf[off:]))
		action := binary.LittleEndian.Uint32(buf[off+4:])
		n := int(binary.LittleEndian.Uint32(buf[off+8:]))
		start := off + 12
		if n < 0 || start+n > len(buf) {
			break
		}
		u := make([]uint16, n/2)
		for i := range u {
			u[i] = binary.LittleEndian.Uint16(buf[start+2*i:])
		}
		out = append(out, Notify{Action: action, Name: string(utf16.Decode(u))})
		if next <= 0 {
			break
		}
		off += next
	}
	return out
}
