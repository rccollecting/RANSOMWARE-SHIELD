// Package defender turns Microsoft Defender Operational events into signals
// (design 4.1, "Defender" sensor). Event ids: 1116/1117 detection, 1123/1124
// Controlled Folder Access block/audit, 5001 real-time protection disabled,
// 5007 configuration change.
package defender

import (
	"encoding/xml"
	"strings"
	"time"

	"ransomware-shield/agent/internal/domain"
)

// Channel is the Defender Operational event channel.
const Channel = "Microsoft-Windows-Windows Defender/Operational"

type eventXML struct {
	System struct {
		EventID     int `xml:"EventID"`
		TimeCreated struct {
			SystemTime string `xml:"SystemTime,attr"`
		} `xml:"TimeCreated"`
	} `xml:"System"`
	Data []struct {
		Name  string `xml:"Name,attr"`
		Value string `xml:",chardata"`
	} `xml:"EventData>Data"`
}

// Parse maps one rendered event XML to a signal. ok is false for events that
// are not signals (other ids, benign configuration changes).
func Parse(raw []byte) (s domain.Signal, ok bool, err error) {
	var e eventXML
	if err := xml.Unmarshal(raw, &e); err != nil {
		return domain.Signal{}, false, err
	}
	data := make(map[string]string, len(e.Data))
	for _, d := range e.Data {
		data[d.Name] = d.Value
	}
	at, _ := time.Parse(time.RFC3339Nano, e.System.TimeCreated.SystemTime)
	s = domain.Signal{At: at}
	switch e.System.EventID {
	case 1116, 1117:
		s.Type = domain.DefenderDetection
		if isRansomFamily(data["Threat Name"]) {
			s.Severity, s.Confidence = 0.9, 0.8
		} else {
			s.Severity, s.Confidence = 0.5, 0.7
		}
	case 1123, 1124:
		s.Type = domain.DefenderCFABlock
		s.Image = data["Process Name"]
		s.Severity, s.Confidence = 0.7, 0.6
		if e.System.EventID == 1124 {
			s.Severity = 0.5 // audit mode: would have blocked
		}
	case 5001:
		s.Type = domain.DefenderTamper
		s.Severity, s.Confidence = 0.7, 0.6
	case 5007:
		if !tamperingChange(data["New value"]) {
			return domain.Signal{}, false, nil
		}
		s.Type = domain.DefenderTamper
		s.Severity, s.Confidence = 0.7, 0.6
	default:
		return domain.Signal{}, false, nil
	}
	return s, true, nil
}

// isRansomFamily reports Defender's ransomware threat category, which prefixes
// the threat name ("Ransom:Win32/Locky.A").
func isRansomFamily(threat string) bool {
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(threat)), "ransom:")
}

// tamperingChange flags a new exclusion or a protection switched off in the
// new value of a 5007 configuration change.
func tamperingChange(newValue string) bool {
	v := strings.ToLower(newValue)
	if strings.Contains(v, `\exclusions\`) {
		return true
	}
	for _, k := range []string{"disablerealtimemonitoring", "disableantispyware", "disablebehaviormonitoring", "disableioavprotection"} {
		if strings.Contains(v, k) && strings.Contains(v, "0x1") {
			return true
		}
	}
	return false
}
