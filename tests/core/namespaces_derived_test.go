package core_test

import "testing"

// Every library a binding names is a namespace of its language, so a call into
// it that nothing describes is listed. Segments are compared whole.
func TestNamespacesDerivedFromBindings(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name, file, src string
		lead            bool
	}{
		{"ruby ::", "a.rb", "OpenSSL::Random.seed_file(path)\n", true},
		{"ruby near miss", "a.rb", "OpenSSLHelper.x(value)\n", false},
		{"rust ::", "a.rs", "fn f() { ring::test::run(x); }\n", true},
		{"rust near miss", "a.rs", "fn f() { ringbuffer::new(8); }\n", false},
		{"csharp in full", "a.cs", "class C { void F() { System.Security.Cryptography.CryptoConfig.CreateFromName(n); } }\n", true},
		{"python without the import", "a.py", "nacl.utils.helper(1)\n", false},
		{"go without the import", "a.go", "package p\nfunc f() { sha3.Helper() }\n", false},
		{"shell has no qualified calls", "a.sh", "openssh.helper x\n", false},
		{"c has no qualified calls", "a.c", "void f(void) { openssl.helper(); }\n", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			doc := manifestRun(t, scanengTree(t, map[string]string{tc.file: tc.src})).Document
			got := false
			for _, l := range doc.Leads {
				got = got || l.Kind == "unmodeled-call"
			}
			if got != tc.lead {
				t.Errorf("lead = %v, want %v: %+v", got, tc.lead, doc.Leads)
			}
		})
	}
}
