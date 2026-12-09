module ransomware-shield/agent

go 1.27

// Cross-module imports resolve through go.work in the monorepo. The
// require/replace pairs keep the module buildable with GOWORK=off.
require (
	go.etcd.io/bbolt v1.5.0
	golang.org/x/sys v0.50.0
	ransomware-shield/contracts/gen/go v0.0.0
	ransomware-shield/contracts/policyguard v0.0.0
)

replace (
	ransomware-shield/contracts/gen/go => ../contracts/gen/go
	ransomware-shield/contracts/policyguard => ../contracts/policyguard
)
