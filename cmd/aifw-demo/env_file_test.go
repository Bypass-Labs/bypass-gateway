package main

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeDemoEnvTestFile(t *testing.T, content []byte, mode os.FileMode) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), demoEnvFileName)
	if err := os.WriteFile(path, content, mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
	return path
}

func unsetEnvForTest(t *testing.T, key string) {
	t.Helper()
	prior, present := os.LookupEnv(key)
	if err := os.Unsetenv(key); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if present {
			_ = os.Setenv(key, prior)
		} else {
			_ = os.Unsetenv(key)
		}
	})
}

func TestLoadEnvFileFromRootsMissingIsOptional(t *testing.T) {
	if err := loadEnvFileFromRoots([]string{t.TempDir()}); err != nil {
		t.Fatalf("loadEnvFileFromRoots: %v", err)
	}
}

func TestLoadEnvFileFromRootsFindsGrandparent(t *testing.T) {
	const key = "AIFW_ENV_FILE_TEST_DISCOVERY"
	unsetEnvForTest(t, key)
	base := t.TempDir()
	path := filepath.Join(base, demoEnvFileName)
	if err := os.WriteFile(path, []byte(key+"=found\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(base, "child", "grandchild")
	if err := os.MkdirAll(root, 0o700); err != nil {
		t.Fatal(err)
	}

	if err := loadEnvFileFromRoots([]string{root}); err != nil {
		t.Fatalf("loadEnvFileFromRoots: %v", err)
	}
	if got := os.Getenv(key); got != "found" {
		t.Fatalf("%s = %q, want found", key, got)
	}
}

func TestLoadEnvFileIgnoreOptOut(t *testing.T) {
	t.Setenv("AIFW_DEMO_IGNORE_ENV_FILE", "1")
	if err := loadEnvFile(); err != nil {
		t.Fatalf("loadEnvFile: %v", err)
	}
}

func TestLoadDemoEnvFileLoadsMissingAndPreservesExplicitEmpty(t *testing.T) {
	const missingKey = "AIFW_ENV_FILE_TEST_MISSING"
	const emptyKey = "AIFW_ENV_FILE_TEST_EMPTY"
	unsetEnvForTest(t, missingKey)
	t.Setenv(emptyKey, "")
	path := writeDemoEnvTestFile(t, []byte(
		"# comment\n\n"+missingKey+" = loaded \n"+emptyKey+"=overwritten\n",
	), 0o600)

	if err := loadDemoEnvFile(path); err != nil {
		t.Fatalf("loadDemoEnvFile: %v", err)
	}
	if got := os.Getenv(missingKey); got != "loaded" {
		t.Fatalf("%s = %q, want loaded", missingKey, got)
	}
	if value, present := os.LookupEnv(emptyKey); !present || value != "" {
		t.Fatalf("explicitly empty environment changed: value=%q present=%v", value, present)
	}
}

func TestLoadDemoEnvFileRejectsMalformedWithoutMutation(t *testing.T) {
	tests := map[string][]byte{
		"missing equals": []byte("AIFW_ENV_ATOMIC=first\nMALFORMED\n"),
		"invalid key":    []byte("AIFW_ENV_ATOMIC=first\n1INVALID=value\n"),
		"empty key":      []byte("AIFW_ENV_ATOMIC=first\n=value\n"),
		"duplicate key":  []byte("AIFW_ENV_ATOMIC=first\nAIFW_ENV_ATOMIC=second\n"),
		"nul value":      []byte("AIFW_ENV_ATOMIC=first\nVALID=value\x00tail\n"),
	}
	for name, content := range tests {
		t.Run(name, func(t *testing.T) {
			unsetEnvForTest(t, "AIFW_ENV_ATOMIC")
			path := writeDemoEnvTestFile(t, content, 0o600)
			if err := loadDemoEnvFile(path); err == nil {
				t.Fatal("expected parse error")
			}
			if _, present := os.LookupEnv("AIFW_ENV_ATOMIC"); present {
				t.Fatal("valid line was applied before the later parse error")
			}
		})
	}
}

func TestLoadDemoEnvFileRequiresBoundedPrivateRegularFile(t *testing.T) {
	t.Run("permissions", func(t *testing.T) {
		path := writeDemoEnvTestFile(t, []byte("VALID=value\n"), 0o644)
		if err := loadDemoEnvFile(path); err == nil || !strings.Contains(err.Error(), "private regular file") {
			t.Fatalf("error = %v", err)
		}
	})

	t.Run("directory", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), demoEnvFileName)
		if err := os.Mkdir(path, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := loadDemoEnvFile(path); err == nil || !strings.Contains(err.Error(), "private regular file") {
			t.Fatalf("error = %v", err)
		}
	})

	t.Run("symlink", func(t *testing.T) {
		dir := t.TempDir()
		target := filepath.Join(dir, "target")
		if err := os.WriteFile(target, []byte("VALID=value\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, demoEnvFileName)
		if err := os.Symlink(target, path); err != nil {
			t.Fatal(err)
		}
		if err := loadDemoEnvFile(path); err == nil || !strings.Contains(err.Error(), "private regular file") {
			t.Fatalf("error = %v", err)
		}
	})

	t.Run("size", func(t *testing.T) {
		path := writeDemoEnvTestFile(t, make([]byte, maxDemoEnvFileBytes+1), 0o600)
		if err := loadDemoEnvFile(path); err == nil || !strings.Contains(err.Error(), "exceeds") {
			t.Fatalf("error = %v", err)
		}
	})
}

func TestLoadDemoEnvFilePropagatesOpenError(t *testing.T) {
	path := writeDemoEnvTestFile(t, []byte("VALID=value\n"), 0o600)
	want := errors.New("open failed")
	err := loadDemoEnvFileWithOpen(path, func(string) (*os.File, error) {
		return nil, want
	})
	if !errors.Is(err, want) {
		t.Fatalf("error = %v, want wrapped %v", err, want)
	}
}

func TestLoadDemoEnvFilePropagatesScannerError(t *testing.T) {
	line := "VALID=" + strings.Repeat("x", maxDemoEnvLineBytes) + "\n"
	path := writeDemoEnvTestFile(t, []byte(line), 0o600)
	if err := loadDemoEnvFile(path); err == nil || !strings.Contains(err.Error(), "scan .env.demo") {
		t.Fatalf("error = %v", err)
	}
}

func TestParseDemoEnvFilePropagatesReaderError(t *testing.T) {
	want := errors.New("read failed")
	_, err := parseDemoEnvFile(errorReader{err: want})
	if !errors.Is(err, want) {
		t.Fatalf("error = %v, want wrapped %v", err, want)
	}
}

type errorReader struct {
	err error
}

func (r errorReader) Read([]byte) (int, error) {
	return 0, r.err
}

func TestApplyDemoEnvRollsBackAndPropagatesSetenvError(t *testing.T) {
	values := make(map[string]string)
	want := errors.New("set failed")
	entries := []demoEnvEntry{{key: "FIRST", value: "one"}, {key: "SECOND", value: "two"}}
	err := applyDemoEnv(entries,
		func(key string) (string, bool) { value, ok := values[key]; return value, ok },
		func(key, value string) error {
			values[key] = value
			if key == "SECOND" {
				return want
			}
			return nil
		},
		func(key string) error { delete(values, key); return nil },
	)
	if !errors.Is(err, want) {
		t.Fatalf("error = %v, want wrapped %v", err, want)
	}
	if len(values) != 0 {
		t.Fatalf("partial environment mutation remains: %v", values)
	}
}

var _ io.Reader = errorReader{}
