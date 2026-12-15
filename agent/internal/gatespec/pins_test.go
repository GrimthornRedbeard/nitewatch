package gatespec

import (
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// setup-go before v6 ignores the go.mod toolchain directive, which would make
// the spec install an older Go than the one the gate was run with.
func TestSetupGoReadsToolchainDirective(t *testing.T) {
	_, w := load(t)
	re := regexp.MustCompile(`^actions/setup-go@[0-9a-f]{40}\s*$`)
	found := false
	for _, j := range w.Jobs {
		for _, s := range j.Steps {
			if strings.HasPrefix(s.Uses, "actions/setup-go") {
				found = true
				if !re.MatchString(s.Uses) {
					t.Errorf("setup-go must be pinned to a full commit SHA: %q", s.Uses)
				}
			}
		}
	}
	if !found {
		t.Fatal("no setup-go step")
	}
	m := regexp.MustCompile(`actions/setup-go@[0-9a-f]{40}\s*#\s*v(\d+)`).FindStringSubmatch(read(t, ".github/workflows/agent.yml"))
	if m == nil {
		t.Fatal("setup-go pin needs a '# vN.N.N' version comment")
	}
	if n, _ := strconv.Atoi(m[1]); n < 6 {
		t.Errorf("setup-go v%d does not read the go.mod toolchain directive; need v6 or later", n)
	}
}

func TestActionsPinnedToSHAs(t *testing.T) {
	_, w := load(t)
	re := regexp.MustCompile(`@[0-9a-f]{40}$`)
	for _, j := range w.Jobs {
		for _, s := range j.Steps {
			if s.Uses != "" && !re.MatchString(s.Uses) {
				t.Errorf("action not pinned to a commit SHA: %q", s.Uses)
			}
		}
	}
}

func TestAnalyserToolsPinned(t *testing.T) {
	raw := read(t, ".github/workflows/agent.yml")
	if strings.Contains(raw, "@latest") {
		t.Error("tools must be pinned to explicit versions, not @latest")
	}
}
