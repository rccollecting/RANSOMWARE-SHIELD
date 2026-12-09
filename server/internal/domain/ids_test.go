package domain

import "testing"

func TestValidUUID(t *testing.T) {
	good := []string{"6f1c2a9e-0c7e-4f43-9c1e-1f2f3a4b5c6d", "00000000-0000-0000-0000-000000000000"}
	bad := []string{"", "6F1C2A9E-0C7E-4F43-9C1E-1F2F3A4B5C6D", "6f1c2a9e0c7e4f439c1e1f2f3a4b5c6d", "6f1c2a9e-0c7e-4f43-9c1e-1f2f3a4b5c6", "evt.a.b", "6f1c2a9e-0c7e-4f43-9c1e-1f2f3a4b5c6g"}
	for _, s := range good {
		if !ValidUUID(s) {
			t.Errorf("ValidUUID(%q) = false, want true", s)
		}
	}
	for _, s := range bad {
		if ValidUUID(s) {
			t.Errorf("ValidUUID(%q) = true, want false", s)
		}
	}
}

func TestEventRowIDIsStableAndScoped(t *testing.T) {
	const ev = "6f1c2a9e-0c7e-4f43-9c1e-1f2f3a4b5c6d"
	a := EventRowID("11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222", ev)
	if !ValidUUID(a) {
		t.Fatalf("EventRowID = %q, not a canonical uuid", a)
	}
	if a != EventRowID("11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222", ev) {
		t.Error("same inputs gave different ids: redeliveries would duplicate")
	}
	if a == EventRowID("33333333-3333-4333-8333-333333333333", "22222222-2222-4222-8222-222222222222", ev) {
		t.Error("another tenant derived the same id: cross-tenant collision")
	}
	if a == EventRowID("11111111-1111-4111-8111-111111111111", "44444444-4444-4444-8444-444444444444", ev) {
		t.Error("another agent derived the same id")
	}
	if a[14] != '5' {
		t.Errorf("version nibble = %q, want 5", a[14])
	}
}
