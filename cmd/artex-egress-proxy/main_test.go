package main

import "testing"

func TestEnvInt(t *testing.T) {
	for _, tc := range []struct {
		val  string
		want int
	}{
		{"", 42}, {"8080", 8080}, {" 9 ", 9}, {"0", 42}, {"-1", 42}, {"abc", 42},
	} {
		t.Setenv("ARTEX_TEST_ENV_INT", tc.val)
		if got := envInt("ARTEX_TEST_ENV_INT", 42); got != tc.want {
			t.Errorf("envInt(%q)=%d want %d", tc.val, got, tc.want)
		}
	}
}
