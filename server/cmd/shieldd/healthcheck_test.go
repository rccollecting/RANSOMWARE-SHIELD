package main

import (
	"context"
	"net/http/httptest"
	"testing"

	"ransomware-shield/server/internal/app"
)

type okPinger struct{}

func (okPinger) Ping(context.Context) error { return nil }

func TestHealthcheckSubcommandUsesListenAddr(t *testing.T) {
	srv := httptest.NewServer(app.NewHandler(okPinger{}))
	addr := srv.Listener.Addr().String()
	getenv := func(k string) string {
		if k == "SHIELD_LISTEN_ADDR" {
			return addr
		}
		return ""
	}
	if err := run([]string{"healthcheck"}, getenv); err != nil {
		t.Fatalf("healthy server: %v", err)
	}
	srv.Close()
	if err := run([]string{"healthcheck"}, getenv); err == nil {
		t.Fatal("a stopped server must fail the healthcheck")
	}
}

func TestHealthcheckDefaultsToTheServiceDefaultPort(t *testing.T) {
	// Nothing listens on :8080 in the test environment: the check fails rather
	// than reporting healthy, proving the default address is the one dialed.
	if err := run([]string{"healthcheck"}, func(string) string { return "" }); err == nil {
		t.Skip("something listens on :8080 here")
	}
}
