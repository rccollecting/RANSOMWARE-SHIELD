//go:build windows

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/rccollecting/ransomware-shield/agent/internal/adapters/store"
	"github.com/rccollecting/ransomware-shield/agent/internal/adapters/windows/svc"
	"github.com/rccollecting/ransomware-shield/agent/internal/app"
	"github.com/rccollecting/ransomware-shield/agent/internal/domain"
	"github.com/rccollecting/ransomware-shield/contracts/gen/go/shieldv1"
)

type statusOut struct {
	Services map[string]string   `json:"services"`
	Source   string              `json:"source"` // "servicio" (status.json) o "base" (agent.db)
	Status   *app.StatusSnapshot `json:"status,omitempty"`
	Note     string              `json:"note,omitempty"`
}

// printStatus muestra el estado. Con el servicio corriendo, la base bbolt
// está bloqueada: se lee status.json, que el servicio escribe cada 5 s. Con
// el servicio parado se lee la base en modo solo lectura.
func printStatus(w io.Writer, dataDir string, asJSON bool) error {
	out := statusOut{Services: map[string]string{}}
	for _, n := range []string{app.AgentServiceName, app.WatchdogServiceName} {
		st, err := svc.State(n)
		if err != nil {
			st = "error: " + err.Error()
		}
		out.Services[n] = st
	}
	running := out.Services[app.AgentServiceName] == "running"

	if running {
		if s, err := app.ReadStatusFile(dataDir); err == nil {
			out.Source, out.Status = "servicio", &s
		}
	}
	if out.Status == nil {
		s, err := statusFromDB(dataDir)
		switch {
		case err == nil:
			out.Source, out.Status = "base", &s
		case errors.Is(err, store.ErrLocked):
			if s, err2 := app.ReadStatusFile(dataDir); err2 == nil {
				out.Source, out.Status = "servicio", &s
			} else {
				out.Note = "la base está en uso y no hay status.json"
			}
		case errors.Is(err, os.ErrNotExist):
			out.Note = "no hay datos en " + dataDir + ": agente no instalado o no enrolado"
		default:
			out.Note = err.Error()
		}
	}

	if asJSON {
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(out)
	}
	fmt.Fprintf(w, "Servicios:   %s=%s  %s=%s\n", app.AgentServiceName, out.Services[app.AgentServiceName],
		app.WatchdogServiceName, out.Services[app.WatchdogServiceName])
	if out.Note != "" {
		fmt.Fprintf(w, "Nota:        %s\n", out.Note)
	}
	s := out.Status
	if s == nil {
		return nil
	}
	ago := func(t time.Time) string {
		if t.IsZero() {
			return "nunca"
		}
		return fmt.Sprintf("%s (hace %s)", t.Local().Format("2006-01-02 15:04:05"), time.Since(t).Round(time.Second))
	}
	fmt.Fprintf(w, "Fuente:      %s, actualizado %s\n", out.Source, ago(s.UpdatedAt))
	fmt.Fprintf(w, "Agente:      %s (tenant %s) en %s, versión %s\n", orDash(s.AgentID), orDash(s.TenantID), orDash(s.Hostname), orDash(s.AgentVersion))
	fmt.Fprintf(w, "Canal:       %s\n", orDash(s.AgentsURL))
	pol := fmt.Sprintf("v%d (seq %d)", s.PolicyVersion, s.PolicySeq)
	if s.PolicyDefault {
		pol += " [valores embebidos por defecto]"
	}
	fmt.Fprintf(w, "Modo:        %s (E1: solo sombra, sin ejecutor)\n", s.ModeEffective)
	fmt.Fprintf(w, "Política:    %s\n", pol)
	hb := ago(s.LastHeartbeat)
	if s.LastHeartbeatError != "" {
		hb += "; último error: " + s.LastHeartbeatError
	}
	fmt.Fprintf(w, "Heartbeat:   %s\n", hb)
	fmt.Fprintf(w, "Outbox:      %d evento(s) pendiente(s)\n", s.OutboxPending)
	mx := fmt.Sprintf("%d", s.MaxScore24h)
	if !s.MaxScoreAt.IsZero() {
		mx += " a las " + s.MaxScoreAt.Local().Format("2006-01-02 15:04:05")
	}
	fmt.Fprintf(w, "Score:       %d (%s); máximo 24 h: %s\n", s.Score, s.Level, mx)
	if len(s.Sensors) > 0 {
		names := make([]string, 0, len(s.Sensors))
		for k := range s.Sensors {
			names = append(names, k)
		}
		sort.Strings(names)
		parts := make([]string, 0, len(names))
		for _, k := range names {
			parts = append(parts, k+"="+s.Sensors[k])
		}
		fmt.Fprintf(w, "Sensores:    %s\n", strings.Join(parts, ", "))
	}
	if len(s.SkippedCanaries) > 0 {
		fmt.Fprintf(w, "Canarios omitidos (carpetas sincronizadas): %s\n", strings.Join(s.SkippedCanaries, ", "))
	}
	if !s.CertNotAfter.IsZero() {
		fmt.Fprintf(w, "Certificado: vence %s, renovación desde %s\n",
			s.CertNotAfter.Local().Format("2006-01-02"), s.CertRenewAt.Local().Format("2006-01-02 15:04"))
	}
	return nil
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// statusFromDB arma el estado leyendo la base sin el servicio.
func statusFromDB(dataDir string) (app.StatusSnapshot, error) {
	var s app.StatusSnapshot
	path := svc.DBPath(dataDir)
	if _, err := os.Stat(path); err != nil {
		return s, err
	}
	db, err := store.Open(path, store.Options{ReadOnly: true, Timeout: 500 * time.Millisecond})
	if err != nil {
		return s, err
	}
	defer db.Close()
	s.UpdatedAt = time.Now()
	s.ModeEffective = domain.E1Mode
	s.Level = shieldv1.LevelNone
	if id, ok, err := db.LoadIdentity(); err == nil && ok {
		s.AgentID, s.TenantID, s.Hostname, s.AgentsURL = id.AgentID, id.TenantID, id.Hostname, id.AgentsURL
		if certs := app.ParseLeaf(id.CertPEM); certs != nil {
			s.CertNotAfter, s.CertRenewAt = certs.NotAfter, app.RenewDue(certs)
		}
	}
	if rec, ok, err := db.LoadPolicy(); err == nil && ok {
		s.PolicyVersion, s.PolicySeq = rec.Version, rec.Seq
	} else {
		s.PolicyVersion, s.PolicyDefault = shieldv1.DefaultPolicy().Version, true
	}
	if n, err := db.OutboxLen(); err == nil {
		s.OutboxPending = n
	}
	var hb time.Time
	if ok, _ := db.GetState(app.StateLastHeartbeat, &hb); ok {
		s.LastHeartbeat = hb
	}
	var pts []domain.ScorePoint
	if ok, _ := db.GetState(app.StateMaxScore, &pts); ok {
		var mt domain.MaxTracker
		mt.Restore(pts)
		s.MaxScore24h, s.MaxScoreAt = mt.Max(time.Now())
	}
	return s, nil
}
