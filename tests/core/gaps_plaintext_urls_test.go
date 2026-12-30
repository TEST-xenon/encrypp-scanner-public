package core_test

import "testing"

func TestGapPlaintextProtocolURLs(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name, src, rule string
		want            bool
	}{
		{"postgres disabled", "DB='postgres://u@db.corp.net/app?sslmode=disable'\n", "signal-postgres-sslmode-disabled", true},
		{"postgres required", "DB='postgres://u@db.corp.net/app?sslmode=require'\n", "signal-postgres-sslmode-disabled", false},
		{"postgres localhost", "DB='postgres://u@localhost/app?sslmode=disable'\n", "signal-postgres-sslmode-disabled", false},
		{"postgres documentation", "DB='postgres://u@db.example.com/app?sslmode=disable'\n", "signal-postgres-sslmode-disabled", false},
		{"redis plain", "R='redis://cache.corp.net:6379'\n", "signal-plaintext-redis", true},
		{"redis secure", "R='rediss://cache.corp.net:6379'\n", "signal-plaintext-redis", false},
		{"redis localhost", "R='redis://localhost:6379'\n", "signal-plaintext-redis", false},
		{"redis documentation", "R='redis://cache.example.com:6379'\n", "signal-plaintext-redis", false},
		{"ldap plain", "L='ldap://dir.corp.net'\n", "signal-plaintext-ldap", true},
		{"ldap documentation", "L='ldap://dir.example.com'\n", "signal-plaintext-ldap", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := manifestRun(t, scanengTree(t, map[string]string{"a.py": tc.src}))
			got := false
			for _, f := range res.Document.Findings {
				if f.Rule == tc.rule {
					got = true
				}
			}
			if got != tc.want {
				t.Fatalf("%s found=%v, want %v; findings: %+v", tc.rule, got, tc.want, res.Document.Findings)
			}
		})
	}
}
