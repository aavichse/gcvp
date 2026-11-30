package buildinfo

import "testing"

func TestString(t *testing.T) {
	for _, name := range []string{"gvpd", "gvpctl"} {
		if got, want := String(name), name+" "+Version; got != want {
			t.Errorf("String(%q) = %q, want %q", name, got, want)
		}
	}
}
