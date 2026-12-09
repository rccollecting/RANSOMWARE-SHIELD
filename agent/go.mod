module github.com/rccollecting/ransomware-shield/agent

go 1.27

require (
	github.com/rccollecting/ransomware-shield/contracts/gen/go v0.0.0
	github.com/rccollecting/ransomware-shield/contracts/policyguard v0.0.0
	go.etcd.io/bbolt v1.5.1
	golang.org/x/sys v0.51.0
)

replace (
	github.com/rccollecting/ransomware-shield/contracts/gen/go => ../contracts/gen/go
	github.com/rccollecting/ransomware-shield/contracts/policyguard => ../contracts/policyguard
)
