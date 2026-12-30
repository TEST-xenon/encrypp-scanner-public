package core_test

import (
	"context"
	"slices"
	"strings"
	"testing"

	"encrypinv/internal/core/finding"
	"encrypinv/internal/core/scan"
	"encrypinv/internal/core/walk"
)

const libraryCallRuleID = "library-call.generic"

func libcallScan(t *testing.T, files map[string]string, on bool) *scan.Result {
	t.Helper()
	res, err := scan.Run(context.Background(), scanengTree(t, files), resolveKB(t), scan.DefaultReaders(), scan.Options{LibraryCalls: on, Walk: walk.Options{Git: walk.GitOff}})
	if err != nil {
		t.Fatal(err)
	}
	if err := res.Document.Validate(); err != nil {
		t.Fatal(err)
	}
	return res
}

func libcallFindings(res *scan.Result) []finding.Finding {
	var out []finding.Finding
	for _, f := range res.Document.Findings {
		if f.Rule == libraryCallRuleID {
			out = append(out, f)
		}
	}
	return out
}

func TestLibraryCallRulePositive(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name, file, src string
		want            []string
	}{
		{"go x/crypto", "a.go", "package a\n\nimport \"golang.org/x/crypto/ed25519\"\n\nfunc f(k, m []byte) {\n\ted25519.SignPrehashed(k, m)\n}\n", []string{"Ed25519"}},
		{"java builder", "A.java", "import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;\n\nclass A {\n  void f() {\n    new JcaContentSignerBuilder(\"SHA256WithRSA\");\n  }\n}\n", []string{"RSA", "SHA-256"}},
		{"ruby", "a.rb", "require 'openssl'\n\ndef f(d)\n  OpenSSL::Digest::SHA256.hexdigest(d)\nend\n", []string{"SHA-256"}},
		{"node", "a.js", "const crypto = require('crypto');\n\nfunction f() {\n  return crypto.createVerify('sha256');\n}\n", []string{"SHA-256"}},
		{"rust path", "a.rs", "fn f() {\n    let k = aws_lc_rs::aead::AES_256_GCM::new(1);\n}\n", []string{"AES"}},
		{"c# in full", "A.cs", "class A {\n  void F(byte[] d) {\n    var h = System.Security.Cryptography.SHA3_256.HashData(d);\n  }\n}\n", []string{"SHA3-256"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			res := libcallScan(t, map[string]string{c.file: c.src}, true)
			var got []string
			for _, f := range res.Document.Findings {
				if f.Evidence == "called" {
					got = append(got, f.Algorithm)
				}
			}
			slices.Sort(got)
			got = slices.Compact(got)
			for _, w := range c.want {
				if !slices.Contains(got, w) {
					t.Errorf("want %s called, got %v (%+v)", w, got, res.Document.Findings)
				}
			}
		})
	}
}

func TestLibraryCallRuleNegative(t *testing.T) {
	t.Parallel()
	cases := []struct{ name, file, src string }{
		{"c# local named rsa", "A.cs", "using System.Security.Cryptography;\nclass A {\n  void F(object rsa, byte[] d) {\n    rsa.SignHashNow(d);\n  }\n}\n"},
		{"windows BCrypt class", "A.cs", "class A {\n  void F() {\n    BCrypt.BCryptCreateHashObject();\n  }\n}\n"},
		{"local java class under a wildcard", "A.java", "import javax.crypto.*;\nclass A {\n  void f() {\n    new CryptoHash1();\n    CryptoHash1.newSha1Hash();\n  }\n}\n"},
		{"kotlin helper", "a.kt", "import javax.crypto.Mac\n\nfun f(s: String) {\n    s.hmacSha1(\"k\")\n}\n"},
		{"own PBKDF2 class", "A.java", "class A {\n  void f() {\n    PBKDF2.createHash(\"x\");\n  }\n}\n"},
		{"no crypto import", "a.js", "function f(foo) {\n  foo.sign('RSA');\n}\n"},
		{"local variable with a library's name", "a.js", "function f(md5) {\n  md5.createSigner('sha1');\n}\n"},
		{"not a whole name", "a.js", "const crypto = require('crypto');\nfunction f() {\n  crypto.createSomething('SHA-2566');\n}\n"},
		{"log call", "a.js", "const log = require('log');\nfunction f() {\n  log.newEntry('RSA');\n}\n"},
		{"getter", "A.java", "import org.bouncycastle.operator.ContentSigner;\nclass A {\n  void f() {\n    org.bouncycastle.asn1.x509.AlgorithmIdentifier.getAlgorithm(\"RSA\");\n  }\n}\n"},
		{"getter with an operation word", "a.js", "const crypto = require('crypto');\nfunction f() {\n  crypto.getAlgorithmForHash('sha256');\n}\n"},
		{"hash function accessor", "a.go", "package a\nimport \"crypto/rsa\"\nfunc f(opts *rsa.PSSOptions) { _ = opts.HashFunc() }\n"},
		{"hash registration", "a.go", "package a\nimport \"crypto\"\nfunc f() { crypto.RegisterHash(crypto.MD4, nil) }\n"},
		{"library and protocol names", "a.js", "const crypto = require('crypto');\nfunction f() {\n  crypto.createContext('TLSv1.2');\n}\n"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			if got := libcallFindings(libcallScan(t, map[string]string{c.file: c.src}, true)); len(got) != 0 {
				t.Errorf("want no general-rule finding, got %+v", got)
			}
		})
	}
}

func TestLibraryCallRuleShape(t *testing.T) {
	t.Parallel()
	// A bound call on the same line already reports the algorithm.
	bound := map[string]string{"a.js": "const crypto = require('crypto');\nconst h = crypto.createHash('sha256'); crypto.createVerifyLater('sha256');\n"}
	if got := libcallFindings(libcallScan(t, bound, true)); len(got) != 0 {
		t.Errorf("same line as a binding: got %+v", got)
	}

	two := map[string]string{"a.js": "const crypto = require('crypto');\nfunction f() {\n  crypto.createVerifyLater('sha256', 'sha1');\n}\n"}
	got := libcallFindings(libcallScan(t, two, true))
	if len(got) != 1 || got[0].Status != finding.StatusAmbiguous || got[0].Confidence != "low" || len(got[0].Candidates) != 2 {
		t.Fatalf("two algorithms: got %+v", got)
	}

	one := map[string]string{"a.js": "const crypto = require('crypto');\nfunction f() {\n  crypto.createVerifyLater('sha256');\n}\n"}
	got = libcallFindings(libcallScan(t, one, true))
	if len(got) != 1 || got[0].Status != finding.StatusResolved || got[0].Confidence != "medium" || got[0].Evidence != "called" || got[0].Line != 3 || !strings.Contains(got[0].Detail, "into crypto;") {
		t.Fatalf("one algorithm: got %+v", got)
	}

	// Off (the default): no finding, and the call stays a lead.
	off := libcallScan(t, one, false)
	if f := libcallFindings(off); len(f) != 0 {
		t.Fatalf("off: got %+v", f)
	}
	if !slices.ContainsFunc(off.Document.Leads, func(l finding.Lead) bool { return l.Symbol == "crypto.createVerifyLater" }) {
		t.Fatalf("off: the call is not a lead: %+v", off.Document.Leads)
	}
}
