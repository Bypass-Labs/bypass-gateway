package main

import (
	"fmt"
	"io"
	"os"
	"strings"
	"testing"
)

func TestRunSetupImportsAdminCredentialsWithoutDisplayingThem(t *testing.T) {
	const (
		email    = "presenter@example.com"
		password = "correct horse battery staple"
	)
	t.Setenv("DEMO_ADMIN_EMAIL", email)
	t.Setenv("DEMO_ADMIN_PASSWORD", password)
	input := fmt.Sprintf("\n\n%s\n", demoConfigsDir(t))

	cfg, output, err := runSetupCaptured(t, input)
	if err != nil {
		t.Fatalf("runSetup: %v", err)
	}
	if cfg.AdminEmail != email || cfg.AdminPassword != password {
		t.Fatal("setup did not retain admin credentials from the environment")
	}
	if strings.Contains(output, email) || strings.Contains(output, password) || strings.Contains(output, "DEMO_ADMIN_") {
		t.Fatalf("setup displayed admin credential material: %q", output)
	}
}

func TestRunSetupRequiresAdminEnvironmentPair(t *testing.T) {
	for _, tt := range []struct {
		name     string
		email    string
		password string
	}{
		{name: "both missing"},
		{name: "email missing", password: "correct horse battery staple"},
		{name: "password missing", email: "presenter@example.com"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("DEMO_ADMIN_EMAIL", tt.email)
			t.Setenv("DEMO_ADMIN_PASSWORD", tt.password)

			_, output, err := runSetupCaptured(t, "")
			if err == nil || !strings.Contains(err.Error(), "DEMO_ADMIN_EMAIL") || !strings.Contains(err.Error(), "DEMO_ADMIN_PASSWORD") {
				t.Fatalf("error = %v, want instruction to set both admin variables", err)
			}
			if output != "" {
				t.Fatalf("setup prompted before validating required admin environment: %q", output)
			}
		})
	}
}

func runSetupCaptured(t *testing.T, input string) (*wcfConfig, string, error) {
	t.Helper()
	inR, inW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	outR, outW, err := os.Pipe()
	if err != nil {
		_ = inR.Close()
		_ = inW.Close()
		t.Fatal(err)
	}
	if _, err := io.WriteString(inW, input); err != nil {
		t.Fatal(err)
	}
	if err := inW.Close(); err != nil {
		t.Fatal(err)
	}

	oldStdin, oldStdout := os.Stdin, os.Stdout
	os.Stdin, os.Stdout = inR, outW
	cfg, setupErr := runSetup()
	os.Stdin, os.Stdout = oldStdin, oldStdout
	_ = inR.Close()
	if err := outW.Close(); err != nil {
		t.Fatal(err)
	}
	raw, err := io.ReadAll(outR)
	_ = outR.Close()
	if err != nil {
		t.Fatal(err)
	}
	return cfg, string(raw), setupErr
}
