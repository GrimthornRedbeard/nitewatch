// Package gatespec holds tests that pin the dormant CI workflow
// (.github/workflows/agent.yml) as the written spec of the Gate 3/4 commands.
// GitHub Actions is disabled by portfolio decision; the file is run by hand.
package gatespec

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

const repoRoot = "../../.."

func read(t *testing.T, rel string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(repoRoot, rel))
	if err != nil {
		t.Fatalf("%s must exist (issue #22): %v", rel, err)
	}
	return string(b)
}

type workflow struct {
	Jobs map[string]struct {
		Steps []struct {
			Run  string         `yaml:"run"`
			Uses string         `yaml:"uses"`
			With map[string]any `yaml:"with"`
		} `yaml:"steps"`
	} `yaml:"jobs"`
}

func load(t *testing.T) (string, workflow) {
	t.Helper()
	raw := read(t, ".github/workflows/agent.yml")
	var w workflow
	if err := yaml.Unmarshal([]byte(raw), &w); err != nil {
		t.Fatalf("agent.yml is not valid YAML: %v", err)
	}
	return raw, w
}

// allRuns returns every `run:` script, whitespace-normalised, with its job name.
func allRuns(w workflow) []string {
	var out []string
	for _, j := range w.Jobs {
		for _, s := range j.Steps {
			if s.Run != "" {
				out = append(out, strings.Join(strings.Fields(s.Run), " "))
			}
		}
	}
	return out
}

func TestWorkflowHeaderStatesDormantSpec(t *testing.T) {
	raw, _ := load(t)
	// header = leading comment block
	var hdr []string
	for _, l := range strings.Split(raw, "\n") {
		if !strings.HasPrefix(strings.TrimSpace(l), "#") {
			break
		}
		hdr = append(hdr, strings.ToLower(l))
	}
	h := strings.Join(hdr, "\n")
	for _, want := range []string{"dormant", "disabled", "locally"} {
		if !strings.Contains(h, want) {
			t.Errorf("header comment must mention %q; header was:\n%s", want, h)
		}
	}
}

func TestWorkflowCoversGateCommands(t *testing.T) {
	_, w := load(t)
	runs := allRuns(w)
	// Each gate command, as a regexp over whitespace-normalised run scripts.
	cmds := map[string]string{
		"gofmt":                 `gofmt -l \.`,
		"go vet linux":          `go vet \./\.\.\.`,
		"go vet windows":        `GOOS=windows go vet \./\.\.\.`,
		"go test race":          `go test -race -count=1 \./\.\.\.`,
		"staticcheck linux":     `staticcheck \./\.\.\.`,
		"staticcheck windows":   `GOOS=windows staticcheck \./\.\.\.`,
		"govulncheck linux":     `govulncheck \./\.\.\.`,
		"govulncheck windows":   `GOOS=windows govulncheck \./\.\.\.`,
		"release build":         `GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" .*\./cmd/nitewatch`,
		"gitleaks over history": `gitleaks detect`,
	}
	for name, pat := range cmds {
		re := regexp.MustCompile(pat)
		found := false
		for _, r := range runs {
			if re.MatchString(r) {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("no workflow step runs %s (pattern %q)", name, pat)
		}
	}
}

func TestLinuxCommandsNotSatisfiedByWindowsOnly(t *testing.T) {
	_, w := load(t)
	for _, tool := range []string{"go vet", "staticcheck", "govulncheck"} {
		plain := regexp.MustCompile(`(^|[;&| ])` + regexp.QuoteMeta(tool) + ` \./\.\.\.`)
		win := regexp.MustCompile(`GOOS=windows ` + regexp.QuoteMeta(tool))
		var hasPlain bool
		for _, r := range allRuns(w) {
			// strip windows invocations, then look for a bare one
			if plain.MatchString(win.ReplaceAllString(r, "")) {
				hasPlain = true
			}
		}
		if !hasPlain {
			t.Errorf("%s needs a linux (no GOOS) invocation in addition to the windows one", tool)
		}
	}
}

func TestGofmtMustBeEmpty(t *testing.T) {
	_, w := load(t)
	for _, r := range allRuns(w) {
		if strings.Contains(r, "gofmt -l") {
			// must fail the step when output is non-empty
			if !regexp.MustCompile(`test -z|\[ -z|\[\[ -z|exit 1|-n "\$`).MatchString(r) {
				t.Errorf("gofmt step does not fail on non-empty output: %q", r)
			}
			return
		}
	}
	t.Error("no gofmt step")
}

func TestGitleaksScansFullHistory(t *testing.T) {
	_, w := load(t)
	raw := read(t, ".github/workflows/agent.yml")
	if !strings.Contains(raw, "fetch-depth: 0") {
		t.Error("checkout must use fetch-depth: 0 so gitleaks sees full history")
	}
	for _, r := range allRuns(w) {
		if strings.Contains(r, "gitleaks") && strings.Contains(r, "--no-git") {
			t.Error("gitleaks must scan git history, not --no-git")
		}
	}
}

func TestGoVersionPinnedFromGoMod(t *testing.T) {
	raw, w := load(t)
	// Not hard-coded: no literal go1.xx / 1.xx go-version.
	if regexp.MustCompile(`go-version:\s*['"]?\d`).MatchString(raw) {
		t.Error("go-version must not be a hard-coded literal")
	}
	if regexp.MustCompile(`go1\.\d+`).MatchString(raw) {
		t.Error("workflow must not hard-code a go1.x version; derive it from agent/go.mod")
	}
	ok := false
	for _, j := range w.Jobs {
		for _, s := range j.Steps {
			if strings.HasPrefix(s.Uses, "actions/setup-go") {
				if f, _ := s.With["go-version-file"].(string); f == "agent/go.mod" {
					ok = true
				}
			}
		}
	}
	if !ok {
		t.Error("a setup-go step must set go-version-file: agent/go.mod")
	}
	// go.mod must keep a toolchain directive to pin from.
	if !regexp.MustCompile(`(?m)^toolchain go1\.\d+\.\d+$`).MatchString(read(t, "agent/go.mod")) {
		t.Error("agent/go.mod lost its toolchain directive")
	}
}

func TestContributingPointsAtWorkflow(t *testing.T) {
	c := read(t, "CONTRIBUTING.md")
	if !strings.Contains(c, ".github/workflows/agent.yml") {
		t.Error("CONTRIBUTING.md must reference .github/workflows/agent.yml")
	}
	lc := strings.ToLower(c)
	if !strings.Contains(lc, "canonical") {
		t.Error("CONTRIBUTING.md must call the workflow the canonical gate list")
	}
}
