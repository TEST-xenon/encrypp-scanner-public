package core_test

import (
	"strings"
	"testing"

	"encrypinv/internal/core/finding"
)

func TestGapConfigSettings(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name, file, positive, negative, rule, algorithm string
		bits                                            int
	}{
		{"xml signature", "saml.xml", `<SignatureMethod Algorithm="http://www.w3.org/2000/09/xmldsig#rsa-sha1"/>`, `<OtherMethod Algorithm="http://www.w3.org/2000/09/xmldsig#rsa-sha1"/>`, "config-xml-signature-method", "SHA1withRSA", 0},
		{"cert manager", "ingress.yaml", "spec:\n  privateKey:\n    algorithm: RSA\n    size: 2048\n", "spec:\n  unrelated:\n    algorithm: RSA\n    size: 2048\n", "config-certificate-private-key", "RSA", 2048},
		{"terraform key", "main.tf", "resource \"tls_private_key\" \"a\" {\n  algorithm = \"RSA\"\n  rsa_bits = 2048\n}\n", "resource \"unrelated\" \"a\" {\n  algorithm = \"RSA\"\n  rsa_bits = 2048\n}\n", "config-terraform-private-key", "RSA", 2048},
		{"kms spec", "main.tf", "resource \"aws_kms_key\" \"a\" {\n  customer_master_key_spec = \"RSA_2048\"\n}\n", "resource \"unrelated\" \"a\" {\n  customer_master_key_spec = \"RSA_2048\"\n}\n", "config-terraform-kms-key", "RSA", 2048},
		{"jwt yaml", "auth.yaml", "auth:\n  jwt:\n    signing_algorithm: RS256\n", "auth:\n  other:\n    signing_algorithm: RS256\n", "config-jwt-signing-algorithm", "SHA256withRSA", 0},
		{"jwt toml", "auth.toml", "[auth.jwt]\nsigning_algorithm = \"RS256\"\n", "[auth.other]\nsigning_algorithm = \"RS256\"\n", "config-jwt-signing-algorithm", "SHA256withRSA", 0},
		{"jwt properties", "auth.properties", "auth.jwt.signing_algorithm=RS256\n", "auth.other.signing_algorithm=RS256\n", "config-jwt-signing-algorithm", "SHA256withRSA", 0},
		{"android cleartext", "network_security_config.xml", `<network-security-config><base-config cleartextTrafficPermitted="true"/></network-security-config>`, `<network-security-config><base-config cleartextTrafficPermitted="false"/></network-security-config>`, "signal-android-cleartext-traffic", "", 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for _, sample := range []struct {
				name, source string
				want         bool
			}{{"positive", tc.positive, true}, {"near miss", tc.negative, false}} {
				t.Run(sample.name, func(t *testing.T) {
					res := manifestRun(t, scanengTree(t, map[string]string{tc.file: sample.source}))
					found := false
					for _, f := range res.Document.Findings {
						if f.Rule == tc.rule && (f.Algorithm == tc.algorithm || strings.Contains(f.Detail, "part of "+tc.algorithm)) && f.KeyBits == tc.bits && f.Status == finding.StatusResolved {
							found = true
						}
					}
					if found != sample.want {
						t.Fatalf("rule %s resolved=%v, want %v; findings: %+v", tc.rule, found, sample.want, res.Document.Findings)
					}
				})
			}
		})
	}
}
