module ransomware-shield/agent

go 1.27

// Cross-module imports resolve through go.work in the monorepo. The
// require/replace pairs keep the module buildable with GOWORK=off.
require (
	github.com/nats-io/jwt/v2 v2.8.3
	github.com/nats-io/nats.go v1.56.0
	github.com/nats-io/nkeys v0.4.18
	go.etcd.io/bbolt v1.5.0
	golang.org/x/sys v0.50.0
	ransomware-shield/contracts/gen/go v0.0.0
	ransomware-shield/contracts/policyguard v0.0.0
)

require (
	github.com/klauspost/compress v1.20.0 // indirect
	github.com/nats-io/nuid v1.0.1 // indirect
	golang.org/x/crypto v0.57.0 // indirect
)

replace (
	ransomware-shield/contracts/gen/go => ../contracts/gen/go
	ransomware-shield/contracts/policyguard => ../contracts/policyguard
)
