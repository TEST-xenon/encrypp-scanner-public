package core_test

import "testing"

func TestGapPartialResults(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name, file, src, rule, algorithm string
		want                             bool
	}{
		{"pgp cipher", "a.sql", "SELECT pgp_sym_encrypt(data, 'k', 'cipher-algo=3des') FROM t;\n", "sql-pgcrypto-pgp-sym-encrypt-cipher", "3DES", true},
		{"pgp near miss", "a.sql", "SELECT pgp_sym_encrypt(data, 'k', 'not-cipher-algo=3des') FROM t;\n", "sql-pgcrypto-pgp-sym-encrypt-cipher", "3DES", false},
		{"bcrypt low cost", "a.rb", "require 'bcrypt'\nBCrypt::Password.create('x', cost: 4)\n", "signal-weak-bcrypt-cost", "", true},
		{"bcrypt adequate cost", "a.rb", "require 'bcrypt'\nBCrypt::Password.create('x', cost: 12)\n", "signal-weak-bcrypt-cost", "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := manifestRun(t, scanengTree(t, map[string]string{tc.file: tc.src}))
			got := false
			for _, f := range res.Document.Findings {
				if f.Rule == tc.rule && f.Algorithm == tc.algorithm && f.Status == "resolved" {
					got = true
				}
			}
			if got != tc.want {
				t.Fatalf("rule %s found=%v, want %v; findings: %+v", tc.rule, got, tc.want, res.Document.Findings)
			}
		})
	}
}
