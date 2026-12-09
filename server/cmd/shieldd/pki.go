package main

import (
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"ransomware-shield/server/internal/adapters/pki"
)

// pkiCommand runs `shieldd pki init [--dev]`. It needs no database, so it does
// not go through app.Load. The master key comes from SHIELD_MASTER_KEY_FILE;
// the environment variable is accepted only outside production.
func pkiCommand(args []string, getenv func(string) string) error {
	if len(args) == 0 || args[0] != "init" {
		return errors.New("usage: shieldd pki init [--dev]")
	}
	fs := flag.NewFlagSet("pki init", flag.ContinueOnError)
	dev := fs.Bool("dev", false, "generate a throwaway master key and PKI for development (refused in production)")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	env := getenv("SHIELD_ENV")
	if env == "" {
		env = "production"
	}
	if *dev && env == "production" {
		return errors.New("pki init --dev is refused when SHIELD_ENV=production")
	}
	dir := getenv("SHIELD_SECRETS_DIR")
	if dir == "" {
		return errors.New("missing required variable SHIELD_SECRETS_DIR")
	}
	master, err := pkiMasterKey(getenv, env)
	if err != nil {
		return err
	}
	return pki.Init(dir, master, pki.InitOptions{Env: env, Dev: *dev, Now: time.Now()})
}

func pkiMasterKey(getenv func(string) string, env string) ([]byte, error) {
	var b64 string
	switch {
	case getenv("SHIELD_MASTER_KEY_FILE") != "":
		raw, err := os.ReadFile(filepath.Clean(getenv("SHIELD_MASTER_KEY_FILE")))
		if err != nil {
			return nil, fmt.Errorf("SHIELD_MASTER_KEY_FILE: %w", err)
		}
		b64 = strings.TrimSpace(string(raw))
	case getenv("SHIELD_MASTER_KEY") != "":
		if env == "production" {
			return nil, errors.New("SHIELD_MASTER_KEY in the environment is not allowed with SHIELD_ENV=production: use SHIELD_MASTER_KEY_FILE")
		}
		b64 = getenv("SHIELD_MASTER_KEY")
	default:
		if env != "production" && getenv("SHIELD_MASTER_KEY_FILE") == "" {
			return nil, nil // --dev generates one; Init rejects nil otherwise
		}
		return nil, errors.New("missing required variable SHIELD_MASTER_KEY_FILE")
	}
	key, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || len(key) != 32 {
		return nil, errors.New("SHIELD_MASTER_KEY_FILE must hold 32 bytes encoded in base64")
	}
	return key, nil
}
