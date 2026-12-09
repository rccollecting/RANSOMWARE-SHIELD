package canary

import (
	"archive/zip"
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ransomware-shield/agent/internal/domain"
)

func TestRunDeploysThenSignalsOnEventAndOnHashBackstop(t *testing.T) {
	r := newRig(t, func(c *Config) {
		c.Now = time.Now
		c.VerifyEvery = 5 * time.Millisecond
		c.MaintainEvery = time.Hour
		c.MuteWindow = time.Millisecond
	})
	events := make(chan FileEvent)
	out := make(chan domain.Signal, 4)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- r.s.Run(ctx, events, out) }()

	var recs []Record
	for deadline := time.Now().Add(2 * time.Second); len(recs) < 2 && time.Now().Before(deadline); {
		time.Sleep(5 * time.Millisecond)
		recs = r.s.Records()
	}
	if len(recs) != 2 {
		t.Fatalf("Run did not deploy: %d records", len(recs))
	}
	time.Sleep(20 * time.Millisecond) // let the mute window of our own writes pass

	events <- FileEvent{Op: OpWrite, PID: 999, Path: recs[0].Path, At: time.Now()}
	select {
	case sig := <-out:
		if sig.Type != domain.CanaryModified || sig.PID != 999 {
			t.Fatalf("event signal = %+v", sig)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no signal from event")
	}

	if err := os.WriteFile(recs[1].Path, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	select {
	case sig := <-out:
		if sig.Type != domain.CanaryModified || sig.PID != 0 {
			t.Fatalf("backstop signal = %+v", sig)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no signal from hash verification")
	}
	cancel()
	if err := <-done; err != nil && err != context.Canceled {
		t.Fatalf("Run returned %v", err)
	}
}

func TestGeneratedContentIsStructurallyValid(t *testing.T) {
	for name, parts := range map[string][]string{
		"!000_Contract_Draft.docx": {"[Content_Types].xml", "word/document.xml"},
		"!000_Budget_Q4.xlsx":      {"[Content_Types].xml", "xl/workbook.xml", "xl/worksheets/sheet1.xml"},
	} {
		data := buildContent(name, filepath.Join("a", name))
		zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
		if err != nil {
			t.Fatalf("%s: not a zip: %v", name, err)
		}
		have := map[string]bool{}
		for _, f := range zr.File {
			have[f.Name] = true
		}
		for _, p := range parts {
			if !have[p] {
				t.Errorf("%s lacks part %s", name, p)
			}
		}
		if len(data) < 30<<10 {
			t.Errorf("%s is only %d bytes", name, len(data))
		}
	}
	pdf := string(buildContent("!000_Bank_Statement.pdf", "seed"))
	if !strings.HasPrefix(pdf, "%PDF-1.4") || !strings.Contains(pdf, "%%EOF") || !strings.Contains(pdf, "startxref") {
		t.Error("pdf is missing header, xref or EOF markers")
	}
	if !bytes.Equal(buildContent("!000_Budget_Q4.xlsx", "s"), buildContent("!000_Budget_Q4.xlsx", "s")) ||
		bytes.Equal(buildContent("!000_Budget_Q4.xlsx", "s"), buildContent("!000_Budget_Q4.xlsx", "t")) {
		t.Error("content must be deterministic per seed and differ across seeds")
	}
}
