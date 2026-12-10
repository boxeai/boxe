package spiffeid

import "testing"

func TestParse(t *testing.T) {
	for _, tc := range []struct {
		in   string
		ok   bool
		want ID
	}{
		{"spiffe://boxe.local/ns/a/sa/b", true, ID{"boxe.local", "/ns/a/sa/b"}},
		{"spiffe://boxe.local/x", true, ID{"boxe.local", "/x"}},
		{"https://boxe.local/ns/a/sa/b", false, ID{}},
		{"spiffe://Boxe.local/ns/a", false, ID{}},
		{"spiffe://boxe.local", false, ID{}},
		{"spiffe://boxe.local/", false, ID{}},
		{"spiffe://boxe.local/ns//sa/b", false, ID{}},
		{"spiffe://boxe.local/ns/../sa/b", false, ID{}},
		{"spiffe://boxe.local/ns/a/", false, ID{}},
		{"spiffe://boxe.local:8443/ns/a", false, ID{}},
		{"spiffe://u@boxe.local/ns/a", false, ID{}},
		{"spiffe://boxe.local/ns/a?q=1", false, ID{}},
		{"spiffe://boxe.local/ns/a#f", false, ID{}},
		{"spiffe://boxe.local/ns/a%2Fb", false, ID{}},
	} {
		got, err := Parse(tc.in)
		if (err == nil) != tc.ok {
			t.Errorf("Parse(%q) error = %v, want ok=%v", tc.in, err, tc.ok)
			continue
		}
		if tc.ok && got != tc.want {
			t.Errorf("Parse(%q) = %+v, want %+v", tc.in, got, tc.want)
		}
		if tc.ok && got.String() != tc.in {
			t.Errorf("Parse(%q).String() = %q", tc.in, got.String())
		}
	}
}

func TestComponent(t *testing.T) {
	id, err := Component("boxe.local", "boxe-system", "boxe-controller")
	if err != nil {
		t.Fatal(err)
	}
	if got, want := id.String(), "spiffe://boxe.local/ns/boxe-system/sa/boxe-controller"; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
	if id.URL().String() != id.String() {
		t.Fatalf("URL %q != %q", id.URL(), id)
	}
	for _, bad := range [][3]string{{"", "a", "b"}, {"BOXE", "a", "b"}, {"boxe.local", "", "b"}, {"boxe.local", "a/b", "c"}, {"boxe.local", "a", ".."}} {
		if _, err := Component(bad[0], bad[1], bad[2]); err == nil {
			t.Errorf("Component(%q) succeeded", bad)
		}
	}
}
