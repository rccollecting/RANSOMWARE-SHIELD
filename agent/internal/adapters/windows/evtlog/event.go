// Package evtlog consume el Event Log de Windows (EvtSubscribe) y convierte
// eventos de Defender y del Service Control Manager en señales crudas
// (design §4.2). El parseo del XML y el mapeo a señales son lógica pura.
package evtlog

import (
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"
)

// Event es la vista de un evento renderizado como XML (EvtRenderEventXml).
type Event struct {
	Provider string
	EventID  uint32
	Channel  string
	Time     time.Time
	ExecPID  uint32
	// Data tiene los <Data Name="..."> de EventData.
	Data map[string]string
	// Binary es el contenido hex de <Binary> (si hay).
	Binary string
}

type xmlEvent struct {
	System struct {
		Provider struct {
			Name string `xml:"Name,attr"`
		} `xml:"Provider"`
		EventID     string `xml:"EventID"`
		Channel     string `xml:"Channel"`
		TimeCreated struct {
			SystemTime string `xml:"SystemTime,attr"`
		} `xml:"TimeCreated"`
		Execution struct {
			ProcessID string `xml:"ProcessID,attr"`
		} `xml:"Execution"`
	} `xml:"System"`
	EventData struct {
		Data []struct {
			Name  string `xml:"Name,attr"`
			Value string `xml:",chardata"`
		} `xml:"Data"`
		Binary string `xml:"Binary"`
	} `xml:"EventData"`
}

// ParseXML parsea el XML de un evento.
func ParseXML(b []byte) (Event, error) {
	var x xmlEvent
	if err := xml.Unmarshal(b, &x); err != nil {
		return Event{}, fmt.Errorf("evtlog: XML inválido: %w", err)
	}
	id, err := strconv.ParseUint(strings.TrimSpace(x.System.EventID), 10, 32)
	if err != nil {
		return Event{}, fmt.Errorf("evtlog: EventID inválido %q", x.System.EventID)
	}
	ev := Event{
		Provider: x.System.Provider.Name,
		EventID:  uint32(id),
		Channel:  x.System.Channel,
		Data:     map[string]string{},
		Binary:   strings.TrimSpace(x.EventData.Binary),
	}
	if t, err := time.Parse(time.RFC3339Nano, x.System.TimeCreated.SystemTime); err == nil {
		ev.Time = t
	}
	if p, err := strconv.ParseUint(x.System.Execution.ProcessID, 10, 32); err == nil {
		ev.ExecPID = uint32(p)
	}
	for i, d := range x.EventData.Data {
		name := d.Name
		if name == "" {
			name = "param" + strconv.Itoa(i+1)
		}
		ev.Data[name] = strings.TrimSpace(d.Value)
	}
	return ev, nil
}

// BinaryUTF16 decodifica <Binary> como texto UTF-16LE (el SCM pone ahí
// "NombreDeServicio/estado" en el 7036).
func (e Event) BinaryUTF16() string {
	raw, err := hex.DecodeString(e.Binary)
	if err != nil || len(raw) < 2 {
		return ""
	}
	u := make([]uint16, 0, len(raw)/2)
	for i := 0; i+1 < len(raw); i += 2 {
		c := uint16(raw[i]) | uint16(raw[i+1])<<8
		if c == 0 {
			break
		}
		u = append(u, c)
	}
	return string(utf16.Decode(u))
}
