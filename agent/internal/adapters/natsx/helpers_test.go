package natsx_test

import (
	"encoding/json"
	"testing"

	"ransomware-shield/agent/internal/domain"
)

func newSignal(id string) domain.AgentEvent {
	return domain.AgentEvent{ID: id, Type: domain.EventSignal, At: at,
		Signal: &domain.Signal{Type: domain.CanaryModified, At: at}}
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
