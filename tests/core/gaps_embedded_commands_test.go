package core_test

import "testing"

func TestGapCommandsEmbeddedInYAML(t *testing.T) {
	t.Parallel()
	files := map[string]string{
		".github/workflows/ci.yml": "jobs:\n  build:\n    steps:\n      - run: openssl genrsa -out k.pem 1024\n      - run: cosign sign --key cosign.key img\n      - run: gpg --armor --detach-sign file\n      - run: |\n          openssl dgst -sha1 file\n          gpg --detach-sign file\n",
		"ci.yml":                   "script:\n  - openssl genrsa 1024\n  - cosign sign img\n",
		"near.yml":                 "jobs:\n  build:\n    steps:\n      - name: 'openssl genrsa 1024'\n      - run: echo 'gpg --detach-sign file'\n",
	}
	res := manifestRun(t, scanengTree(t, files))
	want := map[string]int{"shell-openssl-genrsa": 2, "shell-openssl-digest": 1, "shell-cosign-sign-effect": 2, "shell-gpg-sign-effect": 2}
	for _, f := range res.Document.Findings {
		if f.File == "near.yml" {
			t.Fatalf("near miss reported: %+v", f)
		}
		if _, ok := want[f.Rule]; ok {
			want[f.Rule]--
		}
	}
	for rule, remaining := range want {
		if remaining != 0 {
			t.Errorf("%s remaining %d; findings: %+v", rule, remaining, res.Document.Findings)
		}
	}
}
