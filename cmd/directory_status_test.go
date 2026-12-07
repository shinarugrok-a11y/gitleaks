package cmd

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

// Run the same Cobra entry point in a fresh process for each case. The CLI
// uses process exit codes and global flags, so in-process calls cannot test it.
func TestDirectoryStatusCLIHelper(t *testing.T) {
	if os.Getenv("GITLEAKS_TEST_DIRECTORY_STATUS") != "1" {
		return
	}
	for i, arg := range os.Args {
		if arg == "--" {
			rootCmd.SetArgs(os.Args[i+1:])
			Execute()
			os.Exit(0)
		}
	}
	t.Fatal("missing CLI arguments")
}

func TestDirectoryStatusCLI(t *testing.T) {
	dir := t.TempDir()
	write := func(name, text string) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	cfg := write("rules.toml", `
[[rules]]
id = "fixture"
description = "Synthetic test marker"
regex = 'UNIT_TEST_MARKER_[0-9]+'
`)
	clean := write("clean.txt", "ordinary text\n")
	finding := write("fixture-path.txt", "UNIT_TEST_MARKER_42\n")
	missing := filepath.Join(dir, "missing.txt")

	check := func(t *testing.T, args []string, wantOut string, wantCode int, legacy bool) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		cmdArgs := append([]string{"-test.run=^TestDirectoryStatusCLIHelper$", "--", "dir"}, args...)
		cmd := exec.CommandContext(ctx, os.Args[0], cmdArgs...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "GITLEAKS_TEST_DIRECTORY_STATUS=1", "GITLEAKS_CONFIG=", "GITLEAKS_CONFIG_TOML=")
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		out, err := cmd.Output()
		code := 0
		if err != nil {
			var exitErr *exec.ExitError
			if !errors.As(err, &exitErr) {
				t.Fatal(err)
			}
			code = exitErr.ExitCode()
		}
		if code != wantCode || string(out) != wantOut {
			t.Fatalf("exit %d, stdout %q; want exit %d, stdout %q (stderr %q)", code, out, wantCode, wantOut, stderr.String())
		}
		if !legacy && stderr.Len() != 0 {
			t.Fatalf("unexpected stderr: %q", stderr.String())
		}
	}
	for _, tc := range []struct {
		name string
		args []string
		out  string
		code int
	}{
		{"clean", []string{clean}, "{\"status\":\"clean\"}\n", 0},
		{"finding", []string{finding}, "{\"status\":\"findings\"}\n", 2},
		{"missing", []string{missing}, "{\"status\":\"incomplete\"}\n", 1},
		{"no_target", nil, "{\"status\":\"incomplete\"}\n", 1},
		{"two_targets", []string{clean, finding}, "{\"status\":\"incomplete\"}\n", 1},
		{"empty_target", []string{""}, "{\"status\":\"incomplete\"}\n", 1},
		{"log_override", []string{"--log-level", "fixture-path.txt", finding}, "{\"status\":\"incomplete\"}\n", 1},
		{"verbose", []string{"--verbose", finding}, "{\"status\":\"incomplete\"}\n", 1},
		{"report", []string{"--report-path", "-", finding}, "{\"status\":\"incomplete\"}\n", 1},
		{"diagnostics", []string{"--diagnostics", "http", finding}, "{\"status\":\"incomplete\"}\n", 1},
		{"zero_on_findings", []string{"--exit-code", "0", finding}, "{\"status\":\"incomplete\"}\n", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			check(t, append([]string{"--status-only", "--config", cfg}, tc.args...), tc.out, tc.code, false)
		})
	}
	t.Run("invalid_config", func(t *testing.T) {
		bad := write("bad.toml", "UNIT_TEST_MARKER_42 = [")
		check(t, []string{"--status-only", "--config", bad, clean}, "", 1, false)
	})
	t.Run("symlink_in_directory", func(t *testing.T) {
		tree := filepath.Join(dir, "staging")
		if err := os.Mkdir(tree, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(finding, filepath.Join(tree, "link.txt")); err != nil {
			t.Skipf("cannot create a symlink: %v", err)
		}
		check(t, []string{"--status-only", "--config", cfg, tree}, "{\"status\":\"incomplete\"}\n", 1, false)
	})
	t.Run("unreadable_file", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("requires Unix file permissions")
		}
		unreadable := write("unreadable.txt", "ordinary text\n")
		if err := os.Chmod(unreadable, 0); err != nil {
			t.Fatal(err)
		}
		if f, err := os.Open(unreadable); err == nil {
			f.Close()
			t.Skip("test process can open files regardless of mode")
		}
		check(t, []string{"--status-only", "--config", cfg, unreadable}, "{\"status\":\"incomplete\"}\n", 1, false)
	})
	t.Run("legacy_default", func(t *testing.T) {
		check(t, []string{"--no-banner", "--config", cfg, finding}, "", 1, true)
	})
}
