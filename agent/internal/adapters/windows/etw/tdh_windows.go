//go:build windows

package etw

import (
	"encoding/binary"
	"fmt"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	modTdh                     = windows.NewLazySystemDLL("tdh.dll")
	procTdhGetEventInformation = modTdh.NewProc("TdhGetEventInformation")
)

// Offsets de TRACE_EVENT_INFO y EVENT_PROPERTY_INFO (tdh.h).
const (
	teiTopLevelPropertyCount = 104
	teiPropertyArray         = 112
	epiSize                  = 24
)

// schemaKey identifica un esquema: proveedor (o clase MOF), id, versión y
// opcode (los MOF del kernel se distinguen por opcode).
type schemaKey struct {
	guid    windows.GUID
	id      uint16
	version uint8
	opcode  uint8
}

// SchemaCache guarda un Layout por esquema. NO es seguro para uso
// concurrente: lo usa solo el hilo de ProcessTrace.
type SchemaCache struct {
	m map[schemaKey]*Layout
}

// NewSchemaCache crea la caché.
func NewSchemaCache() *SchemaCache { return &SchemaCache{m: map[schemaKey]*Layout{}} }

// Layout devuelve el esquema del evento (llamando a TDH la primera vez). Si
// TDH no lo conoce guarda nil para no reintentar en cada evento.
func (c *SchemaCache) Layout(r Record) *Layout {
	h := &r.r.Header
	k := schemaKey{guid: h.ProviderID, id: h.Descriptor.ID, version: h.Descriptor.Version, opcode: h.Descriptor.Opcode}
	if l, ok := c.m[k]; ok {
		return l
	}
	props, err := EventSchema(r)
	var l *Layout
	if err == nil {
		l = NewLayout(props)
	}
	c.m[k] = l
	return l
}

// EventSchema consulta TDH por las propiedades de nivel superior del evento.
func EventSchema(r Record) ([]PropDef, error) {
	var size uint32
	ret, _, _ := procTdhGetEventInformation.Call(uintptr(unsafe.Pointer(r.r)), 0, 0, 0, uintptr(unsafe.Pointer(&size)))
	if syscall.Errno(ret) != errInsufficientBf {
		if ret == 0 {
			return nil, fmt.Errorf("TdhGetEventInformation: tamaño 0")
		}
		return nil, fmt.Errorf("TdhGetEventInformation: %w", syscall.Errno(ret))
	}
	buf := make([]byte, size)
	ret, _, _ = procTdhGetEventInformation.Call(uintptr(unsafe.Pointer(r.r)), 0, 0, uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)))
	if ret != 0 {
		return nil, fmt.Errorf("TdhGetEventInformation: %w", syscall.Errno(ret))
	}
	return parseTraceEventInfo(buf)
}

func parseTraceEventInfo(buf []byte) ([]PropDef, error) {
	if len(buf) < teiPropertyArray {
		return nil, fmt.Errorf("TRACE_EVENT_INFO corto")
	}
	n := int(binary.LittleEndian.Uint32(buf[teiTopLevelPropertyCount:]))
	out := make([]PropDef, 0, n)
	for i := 0; i < n; i++ {
		o := teiPropertyArray + i*epiSize
		if o+epiSize > len(buf) {
			return nil, fmt.Errorf("EVENT_PROPERTY_INFO fuera de rango")
		}
		e := buf[o : o+epiSize]
		nameOff := int(binary.LittleEndian.Uint32(e[4:]))
		p := PropDef{
			Flags:  binary.LittleEndian.Uint32(e[0:]),
			InType: binary.LittleEndian.Uint16(e[8:]),
			Count:  binary.LittleEndian.Uint16(e[16:]),
			Length: binary.LittleEndian.Uint16(e[18:]),
		}
		if nameOff > 0 && nameOff < len(buf) {
			p.Name = UTF16(buf[nameOff:])
		}
		out = append(out, p)
	}
	return out, nil
}
