package defender_test

import (
	"fmt"
	"testing"
	"time"

	"ransomware-shield/agent/internal/adapters/windows/defender"
	"ransomware-shield/agent/internal/domain"
)

func evt(id int, data map[string]string) []byte {
	s := `<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><EventID>` +
		fmt.Sprint(id) + `</EventID><TimeCreated SystemTime="2026-01-02T03:04:05.000000000Z"/></System><EventData>`
	for k, v := range data {
		s += `<Data Name="` + k + `">` + v + `</Data>`
	}
	return []byte(s + `</EventData></Event>`)
}

func TestParse(t *testing.T) {
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	tests := []struct {
		name     string
		id       int
		data     map[string]string
		wantOK   bool
		wantType domain.SignalType
		sev      float64
		conf     float64
		image    string
	}{
		{"ransom family 1116", 1116, map[string]string{"Threat Name": "Ransom:Win32/Locky.A"}, true, domain.DefenderDetection, 0.9, 0.8, ""},
		{"ransom family 1117", 1117, map[string]string{"Threat Name": "Ransom:MSIL/Foo"}, true, domain.DefenderDetection, 0.9, 0.8, ""},
		{"other detection", 1116, map[string]string{"Threat Name": "Trojan:Win32/Wacatac"}, true, domain.DefenderDetection, 0.5, 0.7, ""},
		{"cfa block", 1123, map[string]string{"Process Name": `C:\x\evil.exe`}, true, domain.DefenderCFABlock, 0.7, 0.6, `C:\x\evil.exe`},
		{"cfa audit", 1124, map[string]string{"Process Name": `C:\x\evil.exe`}, true, domain.DefenderCFABlock, 0.5, 0.6, `C:\x\evil.exe`},
		{"realtime off", 5001, nil, true, domain.DefenderTamper, 0.7, 0.6, ""},
		{"new exclusion", 5007, map[string]string{"New value": `HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths\C:\evil = 0x0`}, true, domain.DefenderTamper, 0.7, 0.6, ""},
		{"disable realtime", 5007, map[string]string{"New value": `HKLM\SOFTWARE\Microsoft\Windows Defender\Real-Time Protection\DisableRealtimeMonitoring = 0x1`}, true, domain.DefenderTamper, 0.7, 0.6, ""},
		{"benign config change", 5007, map[string]string{"New value": `HKLM\SOFTWARE\Microsoft\Windows Defender\Signature Updates\ASSignatureDue = 0x1`}, false, "", 0, 0, ""},
		{"unrelated id", 1000, nil, false, "", 0, 0, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s, ok, err := defender.Parse(evt(tc.id, tc.data))
			if err != nil || ok != tc.wantOK {
				t.Fatalf("ok=%v err=%v", ok, err)
			}
			if !ok {
				return
			}
			if s.Type != tc.wantType || s.Severity != tc.sev || s.Confidence != tc.conf || s.Image != tc.image || !s.At.Equal(at) {
				t.Fatalf("got %+v", s)
			}
		})
	}
}

func TestParseBadXML(t *testing.T) {
	if _, _, err := defender.Parse([]byte("<Event")); err == nil {
		t.Fatal("want error")
	}
}
