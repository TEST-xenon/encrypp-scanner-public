package core_test

import "testing"

func TestGapCloudKMSCalls(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name, src string
		wantRSA   bool
	}{
		{"key spec", "import boto3\nk = boto3.client('kms')\nk.create_key(KeySpec='RSA_2048', KeyUsage='SIGN_VERIFY')\n", true},
		{"wrong service", "import boto3\nk = boto3.client('s3')\nk.create_key(KeySpec='RSA_2048')\n", false},
		{"lookalike", "k = lookalike.client('kms')\nk.create_key(KeySpec='RSA_2048')\n", false},
		{"runtime spec", "import boto3\nk = boto3.client('kms')\nk.create_key(KeySpec=runtime_spec)\n", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := manifestRun(t, scanengTree(t, map[string]string{"a.py": tc.src}))
			got := false
			for _, f := range res.Document.Findings {
				if f.Rule == "python-boto3-kms-create-key" && f.Algorithm == "RSA" && f.KeyBits == 2048 && f.Status == "resolved" {
					got = true
				}
			}
			if got != tc.wantRSA {
				t.Fatalf("RSA KMS key=%v, want %v; findings: %+v", got, tc.wantRSA, res.Document.Findings)
			}
		})
	}
}
