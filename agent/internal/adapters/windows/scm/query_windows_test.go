//go:build windows

package scm_test

import (
	"context"
	"testing"

	"ransomware-shield/agent/internal/adapters/windows/scm"
)

func TestQueryServiceReadOnly(t *testing.T) {
	st, err := scm.QueryService(context.Background(), "RpcSs")
	if err != nil || st != scm.Running {
		t.Fatalf("RpcSs: %v %v", st, err)
	}
}
