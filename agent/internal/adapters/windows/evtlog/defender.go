package evtlog

import (
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/rccollecting/ransomware-shield/contracts/gen/go/shieldv1"
)

// Canal e IDs de Defender (design §16: 1116/1117 detección y acción,
// 1123/1124 Controlled Folder Access bloqueado/auditado, 5001 protección en
// tiempo real apagada, 5007 cambio de configuración).
const (
	DefenderChannel = "Microsoft-Windows-Windows Defender/Operational"
	DefenderQuery   = "*[System[(EventID=1116 or EventID=1117 or EventID=1123 or EventID=1124 or EventID=5001 or EventID=5007)]]"
)

var rePID = regexp.MustCompile(`(?i)pid:(\d+)`)

// IsRansomwareThreat decide la variante de defender_detection: familia
// ransomware (peso completo) u "other".
func IsRansomwareThreat(threatName, categoryName, categoryID string) bool {
	if strings.HasPrefix(strings.ToLower(threatName), "ransom:") {
		return true
	}
	if strings.Contains(strings.ToLower(threatName), "ransom") {
		return true
	}
	if strings.EqualFold(strings.TrimSpace(categoryName), "ransomware") {
		return true
	}
	return strings.TrimSpace(categoryID) == "50" // Category ID 50 = Ransomware
}

// detectionPath separa la ruta afectada y el PID del campo "Path" de
// 1116/1117: "file:_C:\x.exe; process:_pid:1234,ProcessStart:..."
func detectionPath(v string) (path string, pid uint32) {
	for _, part := range strings.Split(v, ";") {
		part = strings.TrimSpace(part)
		low := strings.ToLower(part)
		switch {
		case strings.HasPrefix(low, "file:_") && path == "":
			path = part[len("file:_"):]
		case strings.HasPrefix(low, "process:_"):
			if m := rePID.FindStringSubmatch(part); m != nil {
				if p, err := strconv.ParseUint(m[1], 10, 32); err == nil {
					pid = uint32(p)
				}
			}
		case strings.HasPrefix(low, "containerfile:_") && path == "":
			path = part[len("containerfile:_"):]
		}
	}
	return path, pid
}

// DefenderSignal convierte un evento de Defender en señal cruda. El PID,
// cuando el evento no lo trae, lo resuelve el sensor por la imagen.
func DefenderSignal(e Event) (shieldv1.Signal, bool) {
	ts := e.Time
	if ts.IsZero() {
		ts = time.Now()
	}
	d := e.Data
	sig := shieldv1.Signal{TS: ts, Detail: map[string]string{"event_id": strconv.Itoa(int(e.EventID))}}
	switch e.EventID {
	case 1116, 1117:
		sig.Type = shieldv1.SigDefenderDetection
		if !IsRansomwareThreat(d["Threat Name"], d["Category Name"], d["Category ID"]) {
			sig.Detail["variant"] = "other"
		}
		sig.Path, sig.PID = detectionPath(d["Path"])
		setIf(sig.Detail, "threat_name", d["Threat Name"])
		setIf(sig.Detail, "threat_id", d["Threat ID"])
		setIf(sig.Detail, "category", d["Category Name"])
		setIf(sig.Detail, "severity", d["Severity Name"])
		setIf(sig.Detail, "action", d["Action Name"])
		setIf(sig.Detail, "process_image", d["Process Name"])
		setIf(sig.Detail, "detection_id", d["Detection ID"])
	case 1123, 1124:
		sig.Type = shieldv1.SigDefenderCFABlock
		if e.EventID == 1124 {
			sig.Detail["variant"] = "audit"
		}
		sig.Path = d["Path"]
		setIf(sig.Detail, "process_image", d["Process Name"])
	case 5001:
		sig.Type = shieldv1.SigDefenderTamper
		sig.Detail["reason"] = "realtime_protection_disabled"
	case 5007:
		key, ok := exclusionAdded(d["Old Value"], d["New Value"])
		if !ok {
			return shieldv1.Signal{}, false
		}
		sig.Type = shieldv1.SigDefenderTamper
		sig.Detail["reason"] = "exclusion_added"
		sig.Detail["exclusion"] = key
	default:
		return shieldv1.Signal{}, false
	}
	return sig, true
}

// exclusionAdded informa si el 5007 agrega una exclusión: la clave nueva
// está bajo \Exclusions\ y no estaba antes.
func exclusionAdded(oldV, newV string) (string, bool) {
	nk := valueKey(newV)
	if nk == "" || !strings.Contains(strings.ToLower(nk), `\exclusions\`) {
		return "", false
	}
	if strings.EqualFold(valueKey(oldV), nk) {
		return "", false // cambió el valor de una exclusión existente
	}
	return nk, true
}

// valueKey saca la clave de "HKLM\...\Paths\C:\x = 0x0".
func valueKey(v string) string {
	v = strings.TrimSpace(v)
	if i := strings.LastIndex(v, " = "); i >= 0 {
		v = v[:i]
	}
	return strings.TrimSpace(v)
}

func setIf(m map[string]string, k, v string) {
	if v != "" {
		m[k] = v
	}
}
