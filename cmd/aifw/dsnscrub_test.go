package main

import (
	"strings"
	"testing"
)

func TestMaskDSN_RedactsPasswords(t *testing.T) {
	cases := []struct {
		name     string
		dsn      string
		secret   string // substring that must NOT appear in the output
		mustHave string
	}{
		{"url userinfo", "postgres://user:s3cret@host:5432/db", "s3cret", "REDACTED"},
		{"url query password", "postgres://user@host:5432/db?password=s3cret&sslmode=require", "s3cret", "REDACTED"},
		{"url query sslpassword", "postgresql://host/db?sslpassword=keypass123", "keypass123", "REDACTED"},
		{"keyvalue form", "host=h user=u password=s3cret dbname=db", "s3cret", "REDACTED"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := maskDSN(tc.dsn)
			if strings.Contains(got, tc.secret) {
				t.Fatalf("password leaked in masked DSN: %q", got)
			}
			if !strings.Contains(got, tc.mustHave) {
				t.Fatalf("expected %q in masked DSN, got %q", tc.mustHave, got)
			}
		})
	}
}
