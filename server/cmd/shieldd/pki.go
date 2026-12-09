package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"ransomware-shield/server/internal/adapters/pki"
	"ransomware-shield/server/internal/keyring"
)

// pkiCommand runs `shieldd pki init [--dev]`. It needs no database, so it does
// not go through app.Load. The master key comes from SHIELD_MASTER_KEY_FILE;
// the environment variable is accepted only outside production.
func pkiCommand(args []string, getenv func(string) string) error {
	if len(args) == 0 || args[0] != "init" {
		return errors.New("usage: shieldd pki init [--dev] [--root-export PATH]")
	}
	fs := flag.NewFlagSet("pki init", flag.ContinueOnError)
	dev := fs.Bool("dev", false, "generate a throwaway master key and PKI for development (refused in production)")
	rootExport := fs.String("root-export", "", "write the root CA private key here (removable media, outside SHIELD_SECRETS_DIR); it is not kept on the server")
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
	if *rootExport == "" && !*dev {
		return errors.New("--root-export PATH is required: the root CA key must leave the server (design 18.5)")
	}
	return pki.Init(dir, master, pki.InitOptions{Env: env, Dev: *dev, Now: time.Now(), RootExportPath: *rootExport})
}

func pkiMasterKey(getenv func(string) string, env string) (*keyring.Ring, error) {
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
	version, key, err := keyring.ParseKey(b64)
	if err != nil {
		return nil, fmt.Errorf("SHIELD_MASTER_KEY_FILE: %w", err)
	}
	return keyring.New(version, map[int][]byte{version: key})
}
