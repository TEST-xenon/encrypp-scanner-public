package core_test

import (
	"testing"
)

func TestGoTokenFamilyMembers(t *testing.T) {
	t.Parallel()
	src := "package a\n\nimport \"github.com/golang-jwt/jwt/v5\"\n\nfunc f() {\n\t_ = jwt.SigningMethodES256\n\t_ = jwt.SigningMethodES999\n}\n"
	res := libcallScan(t, map[string]string{"a.go": src}, false)
	var got []string
	for _, f := range res.Document.Findings {
		if f.Line == 7 {
			t.Errorf("an invented member matched: %+v", f)
		}
		if f.Line == 6 {
			got = append(got, f.Algorithm)
		}
	}
	if len(got) == 0 {
		t.Fatalf("SigningMethodES256 gave nothing: %+v", res.Document.Findings)
	}
}
