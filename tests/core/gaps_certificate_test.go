package core_test

import (
	"testing"

	"encrypinv/internal/core/finding"
)

func TestGapCertificateOperations(t *testing.T) {
	t.Parallel()
	cases := []struct{ name, file, positive, negative, rule, role string }{
		{"go parse", "a.go", "package a\nimport \"crypto/x509\"\nfunc f(b []byte) { _, _ = x509.ParseCertificate(b) }\n", "package a\nfunc f(b []byte) { lookalike.ParseCertificate(b) }\n", "go-x509-parse-certificate-effect", "unknown"},
		{"go verify", "a.go", "package a\nimport \"crypto/x509\"\nfunc f(c *x509.Certificate, o x509.VerifyOptions) { _, _ = c.Verify(o) }\n", "package a\nfunc f(c *Other, o any) { c.Verify(o) }\n", "go-x509-verify-certificate-effect", "verify"},
		{"go tls pair", "a.go", "package a\nimport \"crypto/tls\"\nfunc f() { _, _ = tls.LoadX509KeyPair(\"server.crt\", \"server.key\") }\n", "package a\nfunc f() { lookalike.LoadX509KeyPair(\"a\", \"b\") }\n", "go-tls-load-x509-keypair-effect", "unknown"},
		{"python load", "a.py", "from cryptography import x509\ndef f(data):\n    return x509.load_pem_x509_certificate(data)\n", "def f(data):\n    return lookalike.load_pem_x509_certificate(data)\n", "python-x509-load-certificate-effect", "unknown"},
		{"javascript server", "a.js", "const https=require('https');\nhttps.createServer({cert:'c',key:'k'},h);\n", "const other=require('other');\nother.createServer({cert:'c',key:'k'},h);\n", "javascript-https-create-server-certificate-effect", "unknown"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for _, sample := range []struct {
				name, src string
				want      bool
			}{{"positive", tc.positive, true}, {"near miss", tc.negative, false}} {
				t.Run(sample.name, func(t *testing.T) {
					res := manifestRun(t, scanengTree(t, map[string]string{tc.file: sample.src}))
					found := false
					for _, f := range res.Document.Findings {
						if f.Rule == tc.rule && f.Role == tc.role && f.Status == finding.StatusUnknown && f.Algorithm == "" {
							found = true
						}
					}
					if found != sample.want {
						t.Fatalf("rule %s found=%v, want %v; findings: %+v", tc.rule, found, sample.want, res.Document.Findings)
					}
				})
			}
		})
	}
}
