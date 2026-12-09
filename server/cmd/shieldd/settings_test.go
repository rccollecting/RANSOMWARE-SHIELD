package main

import (
	"testing"
	"time"
)

func env(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

func TestHeartbeatSettings(t *testing.T) {
	s, err := heartbeatSettings(env(nil))
	if err != nil || s.interval != 15*time.Second || s.missLimit != 4 || len(s.serverIPs) != 0 {
		t.Fatalf("defaults = %+v, %v", s, err)
	}
	s, err = heartbeatSettings(env(map[string]string{
		"SHIELD_HEARTBEAT_SECONDS": "30", "SHIELD_HEARTBEAT_MISS_LIMIT": "3", "SHIELD_PUBLIC_IPS": "203.0.113.10,2001:db8::1",
	}))
	if err != nil || s.interval != 30*time.Second || s.missLimit != 3 || len(s.serverIPs) != 2 {
		t.Fatalf("configured = %+v, %v", s, err)
	}
	for k, v := range map[string]string{
		"SHIELD_HEARTBEAT_SECONDS": "0", "SHIELD_HEARTBEAT_MISS_LIMIT": "x", "SHIELD_PUBLIC_IPS": "nope",
	} {
		if _, err := heartbeatSettings(env(map[string]string{k: v})); err == nil {
			t.Errorf("%s=%q must be an error naming the variable", k, v)
		}
	}
}
