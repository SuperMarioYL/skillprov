package cmd

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"
)

// runCobra executes a cobra command with stdout captured, so tests can assert
// on the real CLI output the user sees.
func runCobra(t *testing.T, c *cobra.Command, args ...string) (string, error) {
	t.Helper()
	old := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w
	c.SetArgs(args)
	c.SilenceErrors = true
	c.SilenceUsage = true

	done := make(chan string, 1)
	go func() {
		b, _ := io.ReadAll(r)
		done <- string(b)
	}()
	execErr := c.Execute()
	w.Close()
	os.Stdout = old
	out := <-done
	r.Close()
	return out, execErr
}

// copyTreeCmd recursively copies src into a fresh temp dir.
func copyTreeCmd(t *testing.T, src string) string {
	t.Helper()
	dst := t.TempDir()
	var walk func(s, d string)
	walk = func(s, d string) {
		es, err := os.ReadDir(s)
		if err != nil {
			t.Fatalf("readdir %s: %v", s, err)
		}
		for _, e := range es {
			sp, dp := filepath.Join(s, e.Name()), filepath.Join(d, e.Name())
			if e.IsDir() {
				if err := os.MkdirAll(dp, 0o755); err != nil {
					t.Fatal(err)
				}
				walk(sp, dp)
				continue
			}
			b, err := os.ReadFile(sp)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(dp, b, 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	walk(src, dst)
	return dst
}

// stageCmdSkill copies a testdata fixture into a temp dir and runs the real
// manifest -> sign CLI commands over it, leaving it ready for verify.
func stageCmdSkill(t *testing.T, fixture string) string {
	t.Helper()
	dir := copyTreeCmd(t, filepath.Join("..", "testdata", fixture))
	if out, err := runCobra(t, ManifestCmd("test"), dir); err != nil {
		t.Fatalf("manifest %s: %v\n%s", fixture, err, out)
	}
	if out, err := runCobra(t, SignCmd(), dir, "--key", filepath.Join(t.TempDir(), "dev.key")); err != nil {
		t.Fatalf("sign %s: %v\n%s", fixture, err, out)
	}
	return dir
}

// v0.10 fix-no-color-reverse-video-escape: --no-color must emit zero ANSI
// escapes on both the PASS and REJECTED paths. Before the fix the reverse-video
// sequence \033[7m was hardcoded outside the toggled color variables.
func TestVerifyNoColorEmitsNoANSIEscapes(t *testing.T) {
	cases := []struct {
		fixture  string
		wantPass bool
	}{
		{"clean-skill", true},
		{"poisoned-skill", false},
	}
	for _, tc := range cases {
		dir := stageCmdSkill(t, tc.fixture)
		out, err := runCobra(t, VerifyCmd(), dir, "--no-color")
		if tc.wantPass && err != nil {
			t.Fatalf("%s: verify returned error: %v\n%s", tc.fixture, err, out)
		}
		if !tc.wantPass && err == nil {
			t.Fatalf("%s: verify returned nil error, expected rejection\n%s", tc.fixture, out)
		}
		if strings.Contains(out, "\x1b") {
			t.Errorf("%s: --no-color output contains ESC byte: %q", tc.fixture, out)
		}
		if tc.wantPass && !strings.Contains(out, " PASS ") {
			t.Errorf("%s: --no-color output missing PASS verdict:\n%s", tc.fixture, out)
		}
		if !tc.wantPass && !strings.Contains(out, " REJECTED ") {
			t.Errorf("%s: --no-color output missing REJECTED verdict:\n%s", tc.fixture, out)
		}
	}
}

// Without --no-color the colored and reverse-video output stays unchanged.
func TestVerifyColoredOutputUsesANSIEscapes(t *testing.T) {
	clean := stageCmdSkill(t, "clean-skill")
	out, err := runCobra(t, VerifyCmd(), clean)
	if err != nil {
		t.Fatalf("clean verify: %v\n%s", err, out)
	}
	if !strings.Contains(out, colGreen+colReverse+" PASS "+colReset) {
		t.Errorf("clean colored output missing green reverse-video PASS: %q", out)
	}

	poisoned := stageCmdSkill(t, "poisoned-skill")
	out, err = runCobra(t, VerifyCmd(), poisoned)
	if err == nil {
		t.Fatalf("poisoned verify returned nil error, expected rejection\n%s", out)
	}
	if !strings.Contains(out, colRed+colReverse+" REJECTED "+colReset) {
		t.Errorf("poisoned colored output missing red reverse-video REJECTED: %q", out)
	}
}
