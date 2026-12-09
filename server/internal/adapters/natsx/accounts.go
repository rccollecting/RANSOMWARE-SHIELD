// Package natsx issues the NATS operator-mode identities of the control plane:
// one account per tenant, the SHIELD account for internal jobs, the system
// account, and the user JWTs of agents and services (design 5.2).
package natsx

import (
	"errors"
	"fmt"
	"time"

	"github.com/nats-io/jwt/v2"
	"github.com/nats-io/nkeys"

	"ransomware-shield/server/internal/adapters/pki"
	"ransomware-shield/server/internal/keyring"
)

// Account names. Tenant accounts are named "tenant-<id>".
const (
	ShieldAccountName = "SHIELD"
	SystemAccountName = "SYS"
)

// Tenant account JetStream quota: the EVENTS stream is capped at 1 GB per
// tenant (design 5.2), so 2 GiB of disk leaves room for its consumers.
const (
	tenantDiskQuota = 2 << 30
	shieldDiskQuota = 4 << 30
	maxStreams      = 10
	maxConsumers    = 100
)

// Operator is the NATS operator identity that signs account JWTs.
type Operator struct {
	kp nkeys.KeyPair
}

// NewOperator generates a fresh operator key.
func NewOperator() (*Operator, error) {
	kp, err := nkeys.CreateOperator()
	if err != nil {
		return nil, err
	}
	return &Operator{kp: kp}, nil
}

// PublicKey is the operator's public nkey.
func (o *Operator) PublicKey() string {
	pub, _ := o.kp.PublicKey()
	return pub
}

// Seed returns the operator seed. It is a root secret: callers keep it offline.
func (o *Operator) Seed() ([]byte, error) { return o.kp.Seed() }

// JWT returns the operator JWT naming systemAccount as the system account.
func (o *Operator) JWT(systemAccount string, now time.Time) (string, error) {
	c := jwt.NewOperatorClaims(o.PublicKey())
	c.Name = "shield"
	c.SystemAccount = systemAccount
	c.IssuedAt = now.Unix()
	return c.Encode(o.kp)
}

// Account is a NATS account with its identity key and signed JWT.
type Account struct {
	Name string
	JWT  string
	kp   nkeys.KeyPair
}

// PublicKey is the account's public nkey (its id in the resolver).
func (a *Account) PublicKey() string {
	pub, _ := a.kp.PublicKey()
	return pub
}

// NewTenantAccount creates the account of one tenant: JetStream for its
// EVENTS stream, no imports or exports (tenants share nothing), bearer tokens
// disallowed.
func (o *Operator) NewTenantAccount(tenantID string, now time.Time) (*Account, error) {
	if !validToken(tenantID) {
		return nil, errors.New("natsx: invalid tenant id")
	}
	return o.newAccount("tenant-"+tenantID, now, tenantDiskQuota)
}

// NewShieldAccount creates the SHIELD account for internal jobs (JOBS stream).
func (o *Operator) NewShieldAccount(now time.Time) (*Account, error) {
	return o.newAccount(ShieldAccountName, now, shieldDiskQuota)
}

// NewSystemAccount creates the account the server uses for $SYS operations.
func (o *Operator) NewSystemAccount(now time.Time) (*Account, error) {
	return o.newAccount(SystemAccountName, now, 0)
}

func (o *Operator) newAccount(name string, now time.Time, diskQuota int64) (*Account, error) {
	kp, err := nkeys.CreateAccount()
	if err != nil {
		return nil, err
	}
	pub, _ := kp.PublicKey()
	c := jwt.NewAccountClaims(pub)
	c.Name = name
	c.IssuedAt = now.Unix()
	c.Limits.Imports, c.Limits.Exports, c.Limits.WildcardExports = 0, 0, false
	c.Limits.DisallowBearer = true
	if diskQuota > 0 {
		c.Limits.JetStreamLimits = jwt.JetStreamLimits{
			DiskStorage: diskQuota, Streams: maxStreams, Consumer: maxConsumers,
		}
	}
	token, err := c.Encode(o.kp)
	if err != nil {
		return nil, err
	}
	return &Account{Name: name, JWT: token, kp: kp}, nil
}

// SealSeed encrypts the account seed under the master key, bound to ownerID
// (the tenant id, or the account name for SHIELD and SYS).
func (a *Account) SealSeed(master *keyring.Ring, ownerID string) ([]byte, error) {
	seed, err := a.kp.Seed()
	if err != nil {
		return nil, err
	}
	return pki.SealKey(master, pki.PurposeNATSAccount, ownerID, seed)
}

// LoadAccount rebuilds an Account from its JWT and a SealSeed result.
func LoadAccount(accountJWT string, sealed []byte, master *keyring.Ring, ownerID string) (*Account, error) {
	seed, err := pki.OpenKey(master, pki.PurposeNATSAccount, ownerID, sealed)
	if err != nil {
		return nil, err
	}
	kp, err := nkeys.FromSeed(seed)
	if err != nil {
		return nil, errors.New("natsx: sealed account seed is invalid")
	}
	claims, err := jwt.DecodeAccountClaims(accountJWT)
	if err != nil {
		return nil, fmt.Errorf("natsx: account JWT: %w", err)
	}
	pub, _ := kp.PublicKey()
	if claims.Subject != pub {
		return nil, errors.New("natsx: account JWT does not belong to the sealed key")
	}
	return &Account{Name: claims.Name, JWT: accountJWT, kp: kp}, nil
}

// validToken accepts ids that are a single safe NATS subject token: no dots,
// wildcards or whitespace, so an id can never widen a permission.
func validToken(s string) bool {
	if s == "" || len(s) > 64 || s[0] == '_' {
		return false
	}
	for _, r := range s {
		ok := r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_'
		if !ok {
			return false
		}
	}
	return true
}
