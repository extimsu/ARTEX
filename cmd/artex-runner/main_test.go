package main

import "testing"

func TestEnvOr(t *testing.T) {
	for _, tc := range []struct{ val, want string }{
		{"", "def"}, {"   ", "def"}, {" :9000 ", ":9000"},
	} {
		t.Setenv("ARTEX_TEST_ENV_OR", tc.val)
		if got := envOr("ARTEX_TEST_ENV_OR", "def"); got != tc.want {
			t.Errorf("envOr(%q)=%q want %q", tc.val, got, tc.want)
		}
	}
}
