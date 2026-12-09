// Package etw es un wrapper mínimo de Event Tracing for Windows sin CGO
// (ADR 02): sesión en tiempo real propia, parseo con el esquema de TDH y
// decodificación tipada de Microsoft-Windows-Kernel-File y
// Microsoft-Windows-Kernel-Process.
//
// Lo que está en archivos sin build tag es lógica pura (decodificador de
// propiedades, eventos tipados, seguimiento de FileObject) y se testea en
// cualquier SO con bytes de muestra grabados en esta máquina.
package etw

import (
	"encoding/binary"
	"unicode/utf16"
)

// InType de TDH (tdh.h, _TDH_IN_TYPE). Solo los que sabemos medir.
const (
	InTypeNull                  = 0
	InTypeUnicodeString         = 1
	InTypeAnsiString            = 2
	InTypeInt8                  = 3
	InTypeUint8                 = 4
	InTypeInt16                 = 5
	InTypeUint16                = 6
	InTypeInt32                 = 7
	InTypeUint32                = 8
	InTypeInt64                 = 9
	InTypeUint64                = 10
	InTypeFloat                 = 11
	InTypeDouble                = 12
	InTypeBoolean               = 13
	InTypeBinary                = 14
	InTypeGUID                  = 15
	InTypePointer               = 16
	InTypeFiletime              = 17
	InTypeSystemtime            = 18
	InTypeSID                   = 19
	InTypeHexInt32              = 20
	InTypeHexInt64              = 21
	InTypeManifestCountedString = 22
	InTypeManifestCountedAnsi   = 23
	InTypeManifestCountedBinary = 25
	InTypeCountedString         = 300
	InTypeCountedAnsiString     = 301
	InTypeReversedCountedString = 302
	InTypeReversedCountedAnsi   = 303
	InTypeNonNullTerminatedStr  = 304
	InTypeNonNullTerminatedAnsi = 305
	InTypeUnicodeChar           = 306
	InTypeAnsiChar              = 307
	InTypeSizeT                 = 308
	InTypeHexDump               = 309
	InTypeWbemSID               = 310
)

// Flags de propiedad (tdh.h, PROPERTY_FLAGS).
const (
	PropStruct           = 0x1
	PropParamLength      = 0x2
	PropParamCount       = 0x4
	PropWBEMXmlFragment  = 0x8
	PropParamFixedLength = 0x10
	PropParamFixedCount  = 0x20
)

// PropDef describe una propiedad de nivel superior de un evento, tal como la
// informa TdhGetEventInformation.
type PropDef struct {
	Name   string
	InType uint16
	Flags  uint32
	// Count y Length son el valor fijo, o el índice de la propiedad que lo
	// lleva si Flags tiene PropParamCount / PropParamLength.
	Count  uint16
	Length uint16
}

// Layout es el esquema de un (proveedor, id, versión) listo para recorrer
// los bytes de UserData sin volver a llamar a TDH.
type Layout struct {
	Props []PropDef
	index map[string]int
	// Aux lo usan los decodificadores para cachear índices de propiedades.
	// Igual que el Layout, solo se toca desde el hilo de ProcessTrace.
	Aux any
}

// NewLayout arma un Layout.
func NewLayout(props []PropDef) *Layout {
	l := &Layout{Props: props, index: make(map[string]int, len(props))}
	for i, p := range props {
		l.index[p.Name] = i
	}
	return l
}

// Index devuelve la posición de la propiedad name o -1.
func (l *Layout) Index(name string) int {
	if l == nil {
		return -1
	}
	if i, ok := l.index[name]; ok {
		return i
	}
	return -1
}

// MaxProps es el máximo de propiedades que recorremos por evento.
const MaxProps = 32

// Split corta data en los bytes crudos de cada propiedad, en orden, hasta la
// propiedad upto inclusive (o todas si upto < 0). Devuelve cuántas pudo
// cortar: si encuentra un tipo que no sabe medir, se detiene ahí (las
// anteriores siguen siendo válidas). No reserva memoria.
func (l *Layout) Split(data []byte, ptrSize int, upto int, out *[MaxProps][]byte) int {
	n := len(l.Props)
	if n > MaxProps {
		n = MaxProps
	}
	if upto >= 0 && upto+1 < n {
		n = upto + 1
	}
	off := 0
	for i := 0; i < n; i++ {
		p := l.Props[i]
		if p.Flags&PropStruct != 0 {
			return i
		}
		count := int(p.Count)
		if p.Flags&PropParamCount != 0 {
			v, ok := uintFrom(out, int(p.Count), i)
			if !ok {
				return i
			}
			count = int(v)
		}
		length := int(p.Length)
		if p.Flags&PropParamLength != 0 {
			v, ok := uintFrom(out, int(p.Length), i)
			if !ok {
				return i
			}
			length = int(v)
		}
		if count == 0 && p.Flags&(PropParamCount|PropParamFixedCount) == 0 {
			count = 1
		}
		rest := data[off:]
		size := 0
		for c := 0; c < count; c++ {
			sz, ok := propSize(p.InType, length, ptrSize, rest[size:])
			if !ok {
				return i
			}
			size += sz
		}
		if size > len(rest) {
			return i
		}
		out[i] = rest[:size:size]
		off += size
	}
	return n
}

// uintFrom lee un entero ya cortado (para longitudes y cantidades
// variables).
func uintFrom(out *[MaxProps][]byte, idx, cur int) (uint64, bool) {
	if idx < 0 || idx >= cur || idx >= MaxProps {
		return 0, false
	}
	b := out[idx]
	switch len(b) {
	case 1:
		return uint64(b[0]), true
	case 2:
		return uint64(binary.LittleEndian.Uint16(b)), true
	case 4:
		return uint64(binary.LittleEndian.Uint32(b)), true
	case 8:
		return binary.LittleEndian.Uint64(b), true
	}
	return 0, false
}

// propSize mide un elemento de una propiedad.
func propSize(inType uint16, length, ptrSize int, b []byte) (int, bool) {
	switch inType {
	case InTypeInt8, InTypeUint8, InTypeAnsiChar:
		return 1, len(b) >= 1
	case InTypeInt16, InTypeUint16, InTypeUnicodeChar:
		return 2, len(b) >= 2
	case InTypeInt32, InTypeUint32, InTypeHexInt32, InTypeFloat, InTypeBoolean:
		return 4, len(b) >= 4
	case InTypeInt64, InTypeUint64, InTypeHexInt64, InTypeDouble, InTypeFiletime:
		return 8, len(b) >= 8
	case InTypePointer, InTypeSizeT:
		return ptrSize, len(b) >= ptrSize
	case InTypeGUID, InTypeSystemtime:
		return 16, len(b) >= 16
	case InTypeUnicodeString:
		if length > 0 {
			return length * 2, len(b) >= length*2
		}
		for i := 0; i+1 < len(b); i += 2 {
			if b[i] == 0 && b[i+1] == 0 {
				return i + 2, true
			}
		}
		return len(b) &^ 1, true // sin terminador: hasta el final
	case InTypeAnsiString:
		if length > 0 {
			return length, len(b) >= length
		}
		for i := 0; i < len(b); i++ {
			if b[i] == 0 {
				return i + 1, true
			}
		}
		return len(b), true
	case InTypeBinary, InTypeHexDump:
		return length, len(b) >= length
	case InTypeSID:
		return sidSize(b)
	case InTypeWbemSID:
		// TOKEN_USER (dos punteros) seguido del SID. Si el primer puntero
		// es 0 no hay SID (convención de los eventos MOF del kernel).
		if len(b) < ptrSize {
			return 0, false
		}
		if isZero(b[:ptrSize]) {
			return ptrSize, true
		}
		if len(b) < 2*ptrSize {
			return 0, false
		}
		n, ok := sidSize(b[2*ptrSize:])
		return 2*ptrSize + n, ok
	case InTypeManifestCountedString, InTypeManifestCountedAnsi, InTypeManifestCountedBinary,
		InTypeCountedString, InTypeCountedAnsiString:
		if len(b) < 2 {
			return 0, false
		}
		n := int(binary.LittleEndian.Uint16(b))
		return 2 + n, len(b) >= 2+n
	case InTypeReversedCountedString, InTypeReversedCountedAnsi:
		if len(b) < 2 {
			return 0, false
		}
		n := int(binary.BigEndian.Uint16(b))
		return 2 + n, len(b) >= 2+n
	case InTypeNonNullTerminatedStr, InTypeNonNullTerminatedAnsi:
		return len(b), true
	}
	return 0, false
}

func sidSize(b []byte) (int, bool) {
	if len(b) < 8 {
		return 0, false
	}
	n := 8 + 4*int(b[1])
	return n, len(b) >= n
}

func isZero(b []byte) bool {
	for _, c := range b {
		if c != 0 {
			return false
		}
	}
	return true
}

// U32 lee un entero de 32 bits little endian (0 si no alcanza).
func U32(b []byte) uint32 {
	if len(b) < 4 {
		return 0
	}
	return binary.LittleEndian.Uint32(b)
}

// U64 lee un entero de 64 bits little endian; acepta 4 bytes (puntero de 32).
func U64(b []byte) uint64 {
	switch {
	case len(b) >= 8:
		return binary.LittleEndian.Uint64(b)
	case len(b) >= 4:
		return uint64(binary.LittleEndian.Uint32(b))
	}
	return 0
}

// UTF16 convierte bytes UTF-16LE (con o sin terminador) a string.
func UTF16(b []byte) string {
	n := len(b) / 2
	if n == 0 {
		return ""
	}
	// Camino rápido: rutas ASCII (la gran mayoría) en una sola reserva.
	ascii := true
	end := n
	for i := 0; i < n; i++ {
		lo, hi := b[2*i], b[2*i+1]
		if lo == 0 && hi == 0 {
			end = i
			break
		}
		if hi != 0 || lo >= 0x80 {
			ascii = false
			break
		}
	}
	if ascii {
		out := make([]byte, end)
		for i := 0; i < end; i++ {
			out[i] = b[2*i]
		}
		return string(out)
	}
	u := make([]uint16, 0, n)
	for i := 0; i+1 < len(b); i += 2 {
		c := uint16(b[i]) | uint16(b[i+1])<<8
		if c == 0 {
			break
		}
		u = append(u, c)
	}
	return string(utf16.Decode(u))
}

// Ansi convierte bytes ANSI con terminador opcional.
func Ansi(b []byte) string {
	for i, c := range b {
		if c == 0 {
			return string(b[:i])
		}
	}
	return string(b)
}
