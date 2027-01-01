package countries

import "testing"

func TestName(t *testing.T) {
	for code, want := range map[string]string{
		"de": "Germany", "DE": "Germany", "us": "United States",
		"uk": "United Kingdom", "gb": "United Kingdom",
		"hk": "Hong Kong", "HK": "Hong Kong", "mk": "North Macedonia",
		"xk": "Kosovo", "tw": "Taiwan", "pr": "Puerto Rico",
		// Codes without a name.
		"zz": "zz", "qq": "qq", "xx": "xx", "": "", "?!": "?!",
	} {
		if got := (Names{}).Name(code); got != want {
			t.Errorf("Name(%q) = %q, want %q", code, got, want)
		}
	}
}

func TestSame(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want bool
	}{
		{"uk", "gb", true}, {"GB", "uk", true}, {"de", "DE", true}, {"uk", "uk", true},
		{"de", "nl", false}, {"uk", "ua", false}, {"gbr", "gb", false},
	} {
		if got := (Names{}).Same(c.a, c.b); got != c.want {
			t.Errorf("Same(%q, %q) = %v", c.a, c.b, got)
		}
	}
}
