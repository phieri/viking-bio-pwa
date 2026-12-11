package main

import (
	"bytes"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/phieri/viking-bio-pwa/configurator/internal/storage"
)

func TestLoadDotEnvDoesNotOverwriteExistingValues(t *testing.T) {
	t.Setenv("TEST_KEY", "existing-value")
	t.Setenv("EMPTY_TEST_KEY", "")
	t.Setenv("OTHER_KEY", "")
	if err := os.Unsetenv("OTHER_KEY"); err != nil {
		t.Fatal(err)
	}

	cfgPath := filepath.Join(t.TempDir(), ".env")
	if err := os.WriteFile(cfgPath, []byte("TEST_KEY=from-file\nEMPTY_TEST_KEY=from-file\nOTHER_KEY=from-file\n"), 0o600); err != nil {
		t.Fatalf("write env file: %v", err)
	}

	loadDotEnv(cfgPath)

	if got := os.Getenv("TEST_KEY"); got != "existing-value" {
		t.Fatalf("existing env var should not be overwritten, got %q", got)
	}
	if got, exists := os.LookupEnv("EMPTY_TEST_KEY"); !exists || got != "" {
		t.Fatalf("empty env var should not be overwritten, got %q (exists %t)", got, exists)
	}
	if got := os.Getenv("OTHER_KEY"); got != "from-file" {
		t.Fatalf("new env var should be loaded, got %q", got)
	}
}

func TestLoadDotEnvPreservesEmptyValueAcrossFiles(t *testing.T) {
	t.Setenv("EMPTY_FILE_KEY", "")
	if err := os.Unsetenv("EMPTY_FILE_KEY"); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	first := filepath.Join(dir, ".env")
	second := filepath.Join(dir, "viking-bio.conf")
	for path, content := range map[string]string{
		first:  "EMPTY_FILE_KEY=\n",
		second: "EMPTY_FILE_KEY=lower-priority\n",
	} {
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	loadDotEnv(first)
	loadDotEnv(second)
	if got, exists := os.LookupEnv("EMPTY_FILE_KEY"); !exists || got != "" {
		t.Fatalf("first file's empty value should take precedence, got %q (exists %t)", got, exists)
	}
}

func TestLoadDotEnvReportsErrors(t *testing.T) {
	var output bytes.Buffer
	previous := log.Writer()
	log.SetOutput(&output)
	t.Cleanup(func() { log.SetOutput(previous) })

	dir := t.TempDir()
	loadDotEnv(filepath.Join(dir, "missing"))
	if output.Len() != 0 {
		t.Fatalf("missing optional file should not be logged: %s", output.String())
	}
	path := filepath.Join(dir, "config")
	if err := os.WriteFile(path, []byte("bad\x00key=value\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	loadDotEnv(path)
	if !strings.Contains(output.String(), "invalid key") {
		t.Fatalf("invalid key should be logged: %s", output.String())
	}
	output.Reset()
	loadDotEnv(filepath.Join(path, "child"))
	if !strings.Contains(output.String(), "failed to open") {
		t.Fatalf("file open error should be logged: %s", output.String())
	}
}

func TestNewStoreCreatesDefaultConfigWhenMissing(t *testing.T) {
	dir := t.TempDir()

	if _, err := storage.NewStore(dir); err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	cfgPath := filepath.Join(dir, "viking-bio.conf")
	content, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatalf("read created config: %v", err)
	}
	if len(content) == 0 || !contains(content, "INGEST_TCP_PORT") {
		t.Fatalf("created config should contain the default template, got %q", string(content))
	}
}

func TestNewStorePreservesExistingConfigFile(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "viking-bio.conf")
	want := "INGEST_TCP_PORT=9123\n"
	if err := os.WriteFile(cfgPath, []byte(want), 0o600); err != nil {
		t.Fatalf("write existing config: %v", err)
	}
	if _, err := storage.NewStore(dir); err != nil {
		t.Fatalf("NewStore on existing config: %v", err)
	}
	got, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatalf("read config after NewStore: %v", err)
	}
	if string(got) != want {
		t.Fatalf("existing config should be preserved, got %q", string(got))
	}
}

func contains(b []byte, want string) bool {
	return bytes.Contains(b, []byte(want))
}
