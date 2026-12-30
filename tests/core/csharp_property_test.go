package core_test

import (
	"fmt"
	"reflect"
	"sort"
	"testing"
)

// csUses is "line algorithm mode bits" for every called finding of one file.
func csUses(t *testing.T, name, src string) []string {
	t.Helper()
	doc := manifestRun(t, scanengTree(t, map[string]string{name: src})).Document
	out := []string{}
	for _, f := range doc.Findings {
		if f.Evidence == "called" {
			out = append(out, fmt.Sprintf("%d %s %s %d", f.Line, f.Algorithm, f.Mode, f.KeyBits))
		}
	}
	sort.Strings(out)
	return out
}

func csMethod(body string) string {
	return "using System.Security.Cryptography;\nclass C {\nvoid M() {\n" + body + "\n}\n}\n"
}

func TestCSharpPropertyAssignment(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name, body string
		want       []string
	}{
		{"mode", "var a = Aes.Create();\na.Mode = CipherMode.ECB;", []string{"5 AES ECB 0"}},
		{"constructor call", "var a = new AesManaged();\na.Mode = CipherMode.CBC;", []string{"5 AES CBC 0"}},
		{"des", "DES d = DES.Create();\nd.Mode = CipherMode.ECB;", []string{"5 DES ECB 0"}},
		{"key size", "var a = Aes.Create();\na.KeySize = 128;", []string{"5 AES  128"}},
		{"both on the mode line", "var a = Aes.Create();\na.KeySize = 128;\na.Mode = CipherMode.ECB;", []string{"6 AES ECB 128"}},
		{"two ciphers do not mix", "var a = Aes.Create();\nvar b = TripleDES.Create();\nb.Mode = CipherMode.ECB;\na.Mode = CipherMode.CBC;", []string{"6 3DES ECB 0", "7 AES CBC 0"}},
		{"mode set twice", "var a = Aes.Create();\na.Mode = CipherMode.ECB;\na.Mode = CipherMode.CBC;", []string{"5 AES ECB 0", "6 AES CBC 0"}},
		{"using var", "using var a = Aes.Create();\na.Mode = CipherMode.ECB;", []string{"5 AES ECB 0"}},
		{"using block", "using (Aes a = Aes.Create())\n{\na.Mode = CipherMode.ECB;\n}", []string{"6 AES ECB 0"}},
		{"using block with a constructor", "using (Aes a = new AesCryptoServiceProvider())\n{\na.Mode = CipherMode.ECB;\n}", []string{"6 AES ECB 0"}},
		{"two preprocessor branches", "#if OLD\nusing (Aes a = new AesCryptoServiceProvider())\n{\na.Mode = CipherMode.ECB;\n}\n#else\nusing (Aes a = System.Security.Cryptography.Aes.Create())\n{\na.Mode = CipherMode.ECB;\n}\n#endif", []string{"12 AES ECB 0", "7 AES ECB 0"}},
		{"using without var", "using Aes a = Aes.Create();\na.Mode = CipherMode.ECB;", []string{"5 AES ECB 0"}},
		{"written in full", "using (var a = System.Security.Cryptography.Aes.Create())\n{\na.Mode = System.Security.Cryptography.CipherMode.ECB;\n}", []string{"6 AES ECB 0"}},
		{"before creation", "a.Mode = CipherMode.ECB;\nvar a = Aes.Create();", []string{"5 AES  0"}},
		{"unreadable value", "var a = Aes.Create();\na.Mode = chosen;", []string{"4 AES  0"}},
		{"lookalike", "var a = Aes.Create();\nlookalike.Mode = CipherMode.ECB;", []string{"4 AES  0"}},
		{"untyped variable", "var a = Make();\na.Mode = CipherMode.ECB;", []string{}},
		{"reassigned", "var a = Aes.Create();\na = Make();\na.Mode = CipherMode.ECB;", []string{"4 AES  0"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := csUses(t, "a.cs", csMethod(tc.body)); !reflect.DeepEqual(got, tc.want) {
				t.Errorf("got %q\nwant %q", got, tc.want)
			}
		})
	}
	// Assigning to the name of a function is not calling it.
	if got := csUses(t, "a.py", "import os\nos.urandom = fake\n"); len(got) != 0 {
		t.Errorf("python: %q", got)
	}
	// A key in a configuration file is not a property of a variable.
	if got := csUses(t, "a.yaml", "config:\n  Mode: ECB\n"); len(got) != 0 {
		t.Errorf("yaml: %q", got)
	}
}
