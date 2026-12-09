package app

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"time"
)

// HealthCheck GETs /healthz on the listen address (what the distroless image
// healthcheck runs). It returns nil only on a 200.
func HealthCheck(ctx context.Context, listenAddr string, timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+healthTarget(listenAddr)+"/healthz", nil)
	if err != nil {
		return err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("healthz: status %d", resp.StatusCode)
	}
	return nil
}

// healthTarget turns a listen address into one that can be dialed: a wildcard
// host means this machine.
func healthTarget(listenAddr string) string {
	host, port, err := net.SplitHostPort(listenAddr)
	if err != nil {
		return listenAddr
	}
	if ip := net.ParseIP(host); host == "" || (ip != nil && ip.IsUnspecified()) {
		host = "127.0.0.1"
	}
	return net.JoinHostPort(host, port)
}

type allReady []Pinger

// AllReady is a Pinger that is ready when every dependency is.
func AllReady(deps ...Pinger) Pinger { return allReady(deps) }

func (a allReady) Ping(ctx context.Context) error {
	for _, d := range a {
		if err := d.Ping(ctx); err != nil {
			return err
		}
	}
	return nil
}
