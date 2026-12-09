package evtlog

import (
	"strconv"
	"strings"
	"time"

	"github.com/rccollecting/ransomware-shield/agent/internal/adapters/windows/proc"
	"github.com/rccollecting/ransomware-shield/contracts/gen/go/shieldv1"
)

// Canal y consulta del Service Control Manager. Verificado en Windows Server
// 2022: 7036 (cambio de estado; <Binary> = "Servicio/estado" en UTF-16),
// 7040 (cambio de tipo de inicio; param4 = nombre del servicio) y 7045
// (servicio instalado; ServiceName, ImagePath).
const (
	SystemChannel = "System"
	SCMQuery      = "*[System[Provider[@Name='Service Control Manager'] and (EventID=7036 or EventID=7040 or EventID=7045)]]"
)

// ServiceLists son los servicios vigilados. "*" al final = prefijo.
type ServiceLists struct {
	Backup []string
	AV     []string
}

// DefaultServiceLists son las listas por defecto (configurables).
func DefaultServiceLists() ServiceLists {
	return ServiceLists{
		Backup: []string{
			"VSS", "wbengine", "SQLWriter", "swprv", "SDRSVC",
			"Veeam*", "BackupExec*", "bedbg",
			"Acronis*", "AcrSch2Svc", "AcrsSvc", "MMS", "ARSM",
			"CASAD2D*", "CAARCUpdateSvc", "ShadowProtect*", "stc_raw_agent",
			"GxVss*", "GxCVD*", "GxBlr*", "GxClMgr*", "Altaro*", "Nakivo*", "Cohesity*",
		},
		AV: []string{
			"WinDefend", "Sense", "WdNisSvc", "WdNisDrv", "WdFilter", "WdBoot",
			"SecurityHealthService", "wscsvc", "mpssvc", "MsMpSvc",
			"Sophos*", "SAVService", "SAVAdminService", "McAfee*", "mfemms", "mfefire", "mfevtp",
			"ekrn", "SepMasterService", "SmcService", "CSFalconService", "SentinelAgent",
			"CylanceSvc", "CbDefense", "AVP*", "klnagent", "bdservicehost", "EPSecurityService",
			"EPIntegrationService", "ntrtscan", "TmCCSF", "PSANHost", "AvastSvc", "AVGSvc",
		},
	}
}

// Classify devuelve "backup", "av" o "".
func (l ServiceLists) Classify(service string) string {
	s := strings.ToLower(strings.TrimSpace(service))
	if s == "" {
		return ""
	}
	if matchAny(s, l.AV) {
		return "av"
	}
	if matchAny(s, l.Backup) {
		return "backup"
	}
	return ""
}

func matchAny(s string, pats []string) bool {
	for _, p := range pats {
		p = strings.ToLower(p)
		if strings.HasSuffix(p, "*") {
			if strings.HasPrefix(s, strings.TrimSuffix(p, "*")) {
				return true
			}
		} else if s == p {
			return true
		}
	}
	return false
}

// Estados del SCM (winsvc.h) que aparecen en el <Binary> del 7036.
const (
	serviceStopped   = 1
	serviceDisabled  = 4 // SERVICE_DISABLED como tipo de inicio
	scmEvStateChange = 7036
	scmEvStartType   = 7040
	scmEvInstalled   = 7045
)

// disabledWords: texto localizado de "deshabilitado" en el 7040 (respaldo
// cuando no se puede consultar el SCM).
var disabledWords = []string{"disabled", "deshabilitado", "desactivado", "désactivé", "deaktiviert", "desativado", "disabilitato"}

// SCMDeps son las consultas al sistema que necesita el mapeo (inyectables
// para tests).
type SCMDeps struct {
	// StartType devuelve el tipo de inicio actual del servicio.
	StartType func(service string) (uint32, bool)
	// Attribute busca el proceso que pidió el cambio (net stop, sc ...).
	Attribute func(service string, at time.Time) (pid uint32, ok bool)
}

// SCMSignal convierte un evento del SCM en señal cruda.
func SCMSignal(e Event, lists ServiceLists, deps SCMDeps) (shieldv1.Signal, bool) {
	ts := e.Time
	if ts.IsZero() {
		ts = time.Now()
	}
	var service, change string
	switch e.EventID {
	case scmEvStateChange:
		// <Binary> = "AppXSvc/4": nombre de servicio y estado numérico, sin
		// depender del idioma del sistema.
		b := e.BinaryUTF16()
		i := strings.LastIndexByte(b, '/')
		if i <= 0 {
			return shieldv1.Signal{}, false
		}
		st, err := strconv.Atoi(b[i+1:])
		if err != nil || st != serviceStopped {
			return shieldv1.Signal{}, false
		}
		service, change = b[:i], "stopped"
	case scmEvStartType:
		service = e.Data["param4"]
		disabled := false
		if deps.StartType != nil {
			if t, ok := deps.StartType(service); ok {
				disabled = t == serviceDisabled
			} else {
				disabled = isDisabledWord(e.Data["param3"])
			}
		} else {
			disabled = isDisabledWord(e.Data["param3"])
		}
		if !disabled {
			return shieldv1.Signal{}, false
		}
		change = "disabled"
	case scmEvInstalled:
		// Servicio nuevo cuyo binario es un comando de sabotaje (patrón de
		// PsExec y similares): misma señal que el comando.
		img := e.Data["ImagePath"]
		m, ok := proc.MatchCommandLine("", img)
		if !ok {
			return shieldv1.Signal{}, false
		}
		return shieldv1.Signal{TS: ts, Type: m.Type, Detail: map[string]string{
			"event_id": "7045",
			"rule":     m.Rule,
			"source":   "scm_service_install",
			"service":  e.Data["ServiceName"],
			"cmdline":  truncate(img, 1024),
		}}, true
	default:
		return shieldv1.Signal{}, false
	}
	kind := lists.Classify(service)
	if kind == "" {
		return shieldv1.Signal{}, false
	}
	sig := shieldv1.Signal{TS: ts, Detail: map[string]string{
		"event_id": strconv.Itoa(int(e.EventID)),
		"service":  service,
		"change":   change,
		"kind":     kind,
	}}
	if kind == "av" {
		sig.Type = shieldv1.SigDefenderTamper
		sig.Detail["reason"] = "security_service_" + change
	} else {
		sig.Type = shieldv1.SigBackupServiceStopped
	}
	if deps.Attribute != nil {
		if pid, ok := deps.Attribute(service, ts); ok {
			sig.PID = pid
		}
	}
	return sig, true
}

func isDisabledWord(s string) bool {
	s = strings.ToLower(strings.TrimSpace(s))
	for _, w := range disabledWords {
		if s == w {
			return true
		}
	}
	return false
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}
