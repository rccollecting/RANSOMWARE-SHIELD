package pki

import (
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// File names inside SHIELD_SECRETS_DIR.
const (
	FileRootCert     = "root.crt"
	FileRootKey      = "root.key.enc"
	FileIssuingCert  = "issuing.crt"
	FileIssuingKey   = "issuing.key.enc"
	FileDevMasterKey = "master.key"
)

// secretFileMode keeps every file readable by the owner only.
const secretFileMode = 0o600

// InitOptions controls Init. Env is SHIELD_ENV.
type InitOptions struct {
	Env string
	Dev bool // generate a throwaway master key when none is given; never in production
	Now time.Time
}

// Init creates the platform root CA and the issuing CA in dir, with both
// private keys encrypted under the master key. It never overwrites: if any
// target file exists it fails before writing anything.
func Init(dir string, master []byte, opts InitOptions) error {
	if opts.Dev && opts.Env == "production" {
		return errors.New("pki init --dev is refused when SHIELD_ENV=production")
	}
	names := []string{FileRootCert, FileRootKey, FileIssuingCert, FileIssuingKey}
	generateMaster := opts.Dev && master == nil
	if generateMaster {
		names = append(names, FileDevMasterKey)
	}
	for _, n := range names {
		if _, err := os.Lstat(filepath.Join(dir, n)); err == nil {
			return fmt.Errorf("%s already exists in %s: refusing to overwrite existing PKI material", n, dir)
		}
	}
	var devMasterB64 []byte
	if generateMaster {
		master = make([]byte, 32)
		if _, err := rand.Read(master); err != nil {
			return err
		}
		devMasterB64 = []byte(base64.StdEncoding.EncodeToString(master) + "\n")
	}
	if len(master) != 32 {
		return errors.New("a 32 byte master key is required (SHIELD_MASTER_KEY_FILE)")
	}

	root, err := NewRootCA(opts.Now)
	if err != nil {
		return err
	}
	issuing, err := NewIssuingCA(root, opts.Now)
	if err != nil {
		return err
	}
	rootKey, err := root.SealKey(master, PurposeRootCA)
	if err != nil {
		return err
	}
	issuingKey, err := issuing.SealKey(master, PurposeIssuingCA)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	files := []struct {
		name string
		data []byte
	}{
		{FileRootCert, pemCert(root.Cert)},
		{FileRootKey, rootKey},
		{FileIssuingCert, pemCert(issuing.Cert)},
		{FileIssuingKey, issuingKey},
	}
	if generateMaster {
		files = append(files, struct {
			name string
			data []byte
		}{FileDevMasterKey, devMasterB64})
	}
	for _, f := range files {
		if err := writeNew(filepath.Join(dir, f.name), f.data); err != nil {
			return err
		}
	}
	return nil
}

// LoadIssuing reads the issuing CA (decrypting its key) and the root certificate.
func LoadIssuing(dir string, master []byte) (*CA, *x509.Certificate, error) {
	rootDER, err := readPEMCert(filepath.Join(dir, FileRootCert))
	if err != nil {
		return nil, nil, err
	}
	root, err := x509.ParseCertificate(rootDER)
	if err != nil {
		return nil, nil, err
	}
	certDER, err := readPEMCert(filepath.Join(dir, FileIssuingCert))
	if err != nil {
		return nil, nil, err
	}
	sealed, err := os.ReadFile(filepath.Clean(filepath.Join(dir, FileIssuingKey)))
	if err != nil {
		return nil, nil, err
	}
	ca, err := LoadCA(certDER, sealed, master, PurposeIssuingCA)
	if err != nil {
		return nil, nil, err
	}
	return ca, root, nil
}

func pemCert(c *x509.Certificate) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
}

func readPEMCert(path string) ([]byte, error) {
	raw, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(raw)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("%s: not a PEM certificate", path)
	}
	return block.Bytes, nil
}

// writeNew creates path with mode 0600 and fails if it already exists.
func writeNew(path string, data []byte) error {
	f, err := os.OpenFile(filepath.Clean(path), os.O_WRONLY|os.O_CREATE|os.O_EXCL, secretFileMode)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}
