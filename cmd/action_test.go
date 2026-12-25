package cmd

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// actionRunScript extracts the bash `run:` block of the composite verify action
// from the shipped action.yml, so a test executes the real shipped script.
func actionRunScript(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", ".github", "actions", "skillprov-verify", "action.yml"))
	if err != nil {
		t.Fatalf("read action.yml: %v", err)
	}
	lines := strings.Split(string(b), "\n")
	start := -1
	for i, l := range lines {
		if strings.TrimSpace(l) == "- name: Run skillprov verify" {
			start = i
			break
		}
	}
	if start < 0 {
		t.Fatal("Run skillprov verify step not found in action.yml")
	}
	runIdx := -1
	for i := start; i < len(lines); i++ {
		if strings.TrimSpace(lines[i]) == "run: |" {
			runIdx = i
			break
		}
	}
	if runIdx < 0 {
		t.Fatal("run block not found for Run skillprov verify step")
	}
	var out []string
	baseIndent := -1
	for i := runIdx + 1; i < len(lines); i++ {
		l := lines[i]
		if strings.TrimSpace(l) == "" {
			out = append(out, "")
			continue
		}
		indent := len(l) - len(strings.TrimLeft(l, " "))
		if baseIndent < 0 {
			baseIndent = indent
		}
		if indent < baseIndent {
			break
		}
		out = append(out, l[baseIndent:])
	}
	return strings.Join(out, "\n")
}

// envWith returns os.Environ with the given overrides replacing any existing
// entries of the same name.
func envWith(over map[string]string) []string {
	var env []string
	for _, e := range os.Environ() {
		k := e
		if i := strings.IndexByte(e, '='); i >= 0 {
			k = e[:i]
		}
		if _, ok := over[k]; ok {
			continue
		}
		env = append(env, e)
	}
	for k, v := range over {
		env = append(env, k+"="+v)
	}
	return env
}

// v0.10 fix-verify-action-whitespace-only-dirs: the composite Action's guard
// stripped only ASCII spaces, so newline- or tab-only skill-dirs ran the verify
// loop zero times and exited 0 without verifying. The shipped script now fails
// closed for any whitespace-only list.
func TestVerifyActionWhitespaceOnlySkillDirsFailsClosed(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash not available")
	}
	script := actionRunScript(t)
	scriptPath := filepath.Join(t.TempDir(), "run.sh")
	if err := os.WriteFile(scriptPath, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name string
		dirs string
	}{
		{"newline", "\n"},
		{"tab", "\t"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := exec.Command(bash, scriptPath)
			c.Env = envWith(map[string]string{
				"SKILL_DIR":  "",
				"SKILL_DIRS": tc.dirs,
				"NO_COLOR":   "true",
			})
			var stdout, stderr bytes.Buffer
			c.Stdout = &stdout
			c.Stderr = &stderr
			err := c.Run()
			if err == nil {
				t.Fatalf("action exited 0 for %s-only skill-dirs; stdout=%q", tc.name, stdout.String())
			}
			if !strings.Contains(stderr.String(), "::error::provide skill-dir or skill-dirs") {
				t.Errorf("stderr missing fail-closed error: %q", stderr.String())
			}
		})
	}
}

// With whitespace-only skill-dirs and a valid skill-dir, the action falls back
// to skill-dir and runs verify instead of exiting 0 silently.
func TestVerifyActionFallsBackToSkillDir(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash not available")
	}
	script := actionRunScript(t)
	scriptPath := filepath.Join(t.TempDir(), "run.sh")
	if err := os.WriteFile(scriptPath, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	// Stub skillprov on PATH so the test observes the invocation without
	// needing a built binary.
	binDir := t.TempDir()
	logPath := filepath.Join(t.TempDir(), "calls.log")
	stub := fmt.Sprintf("#!/bin/sh\necho \"$@\" >> '%s'\nexit 0\n", logPath)
	if err := os.WriteFile(filepath.Join(binDir, "skillprov"), []byte(stub), 0o755); err != nil {
		t.Fatal(err)
	}
	skillDir := t.TempDir()

	c := exec.Command(bash, scriptPath)
	c.Env = envWith(map[string]string{
		"SKILL_DIR":  skillDir,
		"SKILL_DIRS": "\n\t \n",
		"NO_COLOR":   "true",
		"PATH":       binDir + ":" + os.Getenv("PATH"),
	})
	var stderr bytes.Buffer
	c.Stderr = &stderr
	if err := c.Run(); err != nil {
		t.Fatalf("action fallback failed: %v stderr=%q", err, stderr.String())
	}
	logged, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("stub skillprov was not invoked: %v (stderr=%q)", err, stderr.String())
	}
	if !strings.Contains(string(logged), "--no-color "+skillDir) {
		t.Errorf("verify was not invoked on fallback skill-dir: log=%q", logged)
	}
}
