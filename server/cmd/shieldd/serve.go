package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/rccollecting/ransomware-shield/server/internal/adapters/httpapi"
	"github.com/rccollecting/ransomware-shield/server/internal/app"
	"github.com/rccollecting/ransomware-shield/server/internal/ports"
)

func cmdServe(envFile, mode string, args []string, stderr io.Writer) error {
	if len(args) > 0 {
		return fmt.Errorf("%s no acepta argumentos: %w", mode, errUsage)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return serve(ctx, envFile, mode, stderr)
}

// serve corre api, worker o ambos hasta que ctx se cancela.
func serve(ctx context.Context, envFile, mode string, stderr io.Writer) error {
	reqs := []app.Requirement{app.NeedDBApp}
	if mode != "worker" {
		reqs = append(reqs, app.NeedMasterKey, app.NeedDomains, app.NeedAgentTLS)
	}
	e, err := loadEnv(envFile, stderr, reqs...)
	if err != nil {
		return err
	}
	defer e.close()
	log := e.log
	log.Info("iniciando", "modo", mode, "version", version, "env", e.cfg.Env, "db", e.cfg.DB.Host)

	db, err := e.openApp(ctx)
	if err != nil {
		return err
	}
	defer db.Close()

	var sealer ports.Sealer
	var ca ports.CertAuthority
	var issuerPool *x509.CertPool
	if mode != "worker" {
		s, err := e.sealer()
		if err != nil {
			return err
		}
		sealer = s
		c, err := loadCA(ctx, db, s, log)
		if err != nil {
			return err
		}
		if c != nil {
			ca = c
			issuerPool = c.IssuerPool()
		}
	}
	svc := e.services(db, sealer, ca)

	var wg sync.WaitGroup
	errc := make(chan error, 3)
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	if mode == "worker" || mode == "all" {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := svc.RunWorker(ctx); err != nil {
				errc <- err
			}
		}()
	}
	if mode == "api" || mode == "all" {
		h := httpapi.New(svc, httpapi.Options{Dev: e.cfg.IsDev(), TrustedProxies: e.cfg.TrustedProxyCIDRs,
			AgentAuthMode: e.cfg.AgentAuthMode, Version: version, Log: log})
		appSrv := newHTTPServer(e.cfg.APIListen, h.AppHandler())
		agentSrv := newHTTPServer(e.cfg.AgentListen, h.AgentHandler())
		if e.cfg.AgentAuthMode == app.AgentAuthDirectMTLS {
			if issuerPool == nil {
				return errors.New("modo direct-mtls: falta inicializar la PKI (`shieldd pki init`) para verificar certificados de agentes")
			}
			cert, err := tls.LoadX509KeyPair(e.cfg.AgentTLSCertFile, e.cfg.AgentTLSKeyFile)
			if err != nil {
				return fmt.Errorf("SHIELD_AGENT_TLS_CERT_FILE/SHIELD_AGENT_TLS_KEY_FILE: %w", err)
			}
			agentSrv.TLSConfig = &tls.Config{
				MinVersion:   tls.VersionTLS12,
				Certificates: []tls.Certificate{cert},
				ClientAuth:   tls.RequireAndVerifyClientCert,
				ClientCAs:    issuerPool,
			}
		}
		start := func(name string, srv *http.Server, useTLS bool) {
			wg.Add(1)
			go func() {
				defer wg.Done()
				log.Info("escuchando", "listener", name, "addr", srv.Addr, "tls", useTLS)
				var err error
				if useTLS {
					err = srv.ListenAndServeTLS("", "")
				} else {
					err = srv.ListenAndServe()
				}
				if err != nil && !errors.Is(err, http.ErrServerClosed) {
					errc <- fmt.Errorf("listener %s (%s): %w", name, srv.Addr, err)
				}
			}()
		}
		start("app", appSrv, false)
		start("agents", agentSrv, e.cfg.AgentAuthMode == app.AgentAuthDirectMTLS)
		go func() {
			<-ctx.Done()
			sctx, c := context.WithTimeout(context.Background(), 20*time.Second)
			defer c()
			_ = appSrv.Shutdown(sctx)
			_ = agentSrv.Shutdown(sctx)
		}()
	}

	var runErr error
	select {
	case <-ctx.Done():
	case runErr = <-errc:
		log.Error("deteniendo por error", "err", runErr)
	}
	cancel()
	wg.Wait()
	log.Info("detenido")
	return runErr
}

func newHTTPServer(addr string, h http.Handler) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       60 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}
}
