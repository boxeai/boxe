package systemd

import "testing"

func TestUnitNameAndParse(t *testing.T) {
	name, err := UnitName("gate1-abc_01")
	if err != nil {
		t.Fatalf("UnitName: %v", err)
	}
	if name != "boxe-vm-gate1-abc_01.service" {
		t.Fatalf("got %q, want boxe-vm-gate1-abc_01.service", name)
	}
	id, ok := ParseVMID(name)
	if !ok || id != "gate1-abc_01" {
		t.Fatalf("ParseVMID(%q) = (%q, %v), want (gate1-abc_01, true)", name, id, ok)
	}
	for _, bad := range []string{"", "../escape", "a/b", "a b", "a.b"} {
		if _, err := UnitName(bad); err == nil {
			t.Errorf("UnitName(%q) succeeded, want error", bad)
		}
	}
	for _, bad := range []string{"", "boxe-vm-.service", "other.service", "boxe-vm-x.scope"} {
		if _, ok := ParseVMID(bad); ok {
			t.Errorf("ParseVMID(%q) = true, want false", bad)
		}
	}
}
