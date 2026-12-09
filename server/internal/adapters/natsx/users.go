package natsx

import (
	"errors"
	"time"

	"github.com/nats-io/jwt/v2"
	"github.com/nats-io/nkeys"
)

// MaxUserTTL caps the lifetime of any user JWT. Agents get a fresh JWT when
// they renew their certificate, so a stolen one dies quickly.
const MaxUserTTL = 7 * 24 * time.Hour

// maxPayload bounds one message (the signal batches are far smaller).
const maxPayload = 1 << 20

// maxAgentSubs bounds the subscriptions one agent can hold.
const maxAgentSubs = 16

// IssueAgentUser signs a user JWT for an agent's public nkey. The agent can
// publish only its own events and heartbeat plus the rpc subjects, and
// subscribe only to its own command nudges, the broadcast and its own inbox
// (the client must use the inbox prefix "_INBOX.<agent>"). The agent id must
// be a single safe token so it can never widen a permission.
func (a *Account) IssueAgentUser(agentID, userPublicKey string, now time.Time, ttl time.Duration) (string, error) {
	if !validToken(agentID) {
		return "", errors.New("natsx: invalid agent id")
	}
	c, err := a.newUserClaims(userPublicKey, now, ttl)
	if err != nil {
		return "", err
	}
	c.Name = "agent-" + agentID
	c.Pub.Allow.Add("evt."+agentID+".>", "hb."+agentID, "rpc.policy.get", "rpc.cmd.pending", "rpc.cert.renew")
	c.Sub.Allow.Add("cmd."+agentID, "ctl.broadcast", "_INBOX."+agentID+".>")
	c.Limits.Subs = maxAgentSubs
	c.Limits.Payload = maxPayload
	c.AllowedConnectionTypes.Add(jwt.ConnectionTypeStandard, jwt.ConnectionTypeWebsocket)
	return c.Encode(a.kp)
}

// IssueServiceUser signs the ingest service user of a tenant account. It reads
// events and requests, answers only the requests it received, and nudges
// agents.
func (a *Account) IssueServiceUser(userPublicKey string, now time.Time, ttl time.Duration) (string, error) {
	c, err := a.newUserClaims(userPublicKey, now, ttl)
	if err != nil {
		return "", err
	}
	c.Name = "ingest"
	c.Pub.Allow.Add("cmd.*", "ctl.broadcast", "$JS.>")
	c.Sub.Allow.Add("evt.>", "hb.*", "rpc.>", "_INBOX.>", "$JS.>")
	c.Resp = &jwt.ResponsePermission{MaxMsgs: 1, Expires: time.Minute}
	return c.Encode(a.kp)
}

func (a *Account) newUserClaims(userPublicKey string, now time.Time, ttl time.Duration) (*jwt.UserClaims, error) {
	if ttl <= 0 || ttl > MaxUserTTL {
		return nil, errors.New("natsx: user JWT ttl must be positive and at most " + MaxUserTTL.String())
	}
	if !nkeys.IsValidPublicUserKey(userPublicKey) {
		return nil, errors.New("natsx: not a public user nkey")
	}
	c := jwt.NewUserClaims(userPublicKey)
	c.IssuedAt = now.Unix()
	c.Expires = now.Add(ttl).Unix()
	c.BearerToken = false
	return c, nil
}
