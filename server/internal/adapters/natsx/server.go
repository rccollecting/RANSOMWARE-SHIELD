package natsx

import (
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/nats-io/jwt/v2"
	"github.com/nats-io/nats.go"
)

// claimsUpdateSubject is how the full resolver accepts an account JWT.
const claimsUpdateSubject = "$SYS.REQ.CLAIMS.UPDATE"

const pushTimeout = 5 * time.Second

// IssueSystemUser signs a user for the system account, used by the control
// plane to push account JWTs. It is short lived and never given to agents.
func (a *Account) IssueSystemUser(userPublicKey string, now time.Time, ttl time.Duration) (string, error) {
	c, err := a.newUserClaims(userPublicKey, now, ttl)
	if err != nil {
		return "", err
	}
	c.Name = "control-plane"
	c.Pub.Allow.Add("$SYS.>", "_INBOX.>")
	c.Sub.Allow.Add("$SYS.>", "_INBOX.>")
	return c.Encode(a.kp)
}

// RenderServerFiles returns the public files nats.conf includes, keyed by file
// name: the operator JWT, the system account id and the preloaded system
// account JWT. None of them is secret.
func RenderServerFiles(op *Operator, sys *Account, now time.Time) (map[string][]byte, error) {
	operatorJWT, err := op.JWT(sys.PublicKey(), now)
	if err != nil {
		return nil, err
	}
	return map[string][]byte{
		"operator.jwt":          []byte(operatorJWT + "\n"),
		"system_account.conf":   []byte(fmt.Sprintf("system_account: %s\n", sys.PublicKey())),
		"resolver_preload.conf": []byte(fmt.Sprintf("resolver_preload: {\n  %s: %q\n}\n", sys.PublicKey(), sys.JWT)),
	}, nil
}

// PushAccount registers or updates an account JWT in the full resolver. nc
// must be connected as a system account user.
func PushAccount(nc *nats.Conn, accountJWT string) error {
	if _, err := jwt.DecodeAccountClaims(accountJWT); err != nil {
		return fmt.Errorf("natsx: account JWT: %w", err)
	}
	msg, err := nc.Request(claimsUpdateSubject, []byte(accountJWT), pushTimeout)
	if err != nil {
		return fmt.Errorf("natsx: push account: %w", err)
	}
	var resp struct {
		Error *struct {
			Code        int    `json:"code"`
			Description string `json:"description"`
		} `json:"error"`
	}
	if err := json.Unmarshal(msg.Data, &resp); err != nil {
		return fmt.Errorf("natsx: push account: unreadable reply %q", msg.Data)
	}
	if resp.Error != nil {
		return errors.New("natsx: push account refused: " + resp.Error.Description)
	}
	return nil
}
