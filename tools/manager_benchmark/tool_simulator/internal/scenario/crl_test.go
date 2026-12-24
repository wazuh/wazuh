package scenario

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestCrlIsAgentModeOnly(t *testing.T) {
	path := filepath.Join("..", "..", "..", "scenarios", "crl.json")
	if _, err := Load(path, ""); err != nil {
		t.Fatalf("the shipped crl scenario must load: %v", err)
	}
	if _, err := Load(path, "uds"); err == nil || !strings.Contains(err.Error(), "crl is agent-mode only") {
		t.Fatalf("crl in uds mode must be refused, got %v", err)
	}
}

func TestCrlTakesOnlyTimingFields(t *testing.T) {
	// Every field the loader refuses on a crl step, one at a time, so dropping any
	// of them from the check fails here.
	fields := map[string]string{
		"documents":      `"documents": {"count": 1}`,
		"contexts":       `"contexts": {"count": 1}`,
		"dump":           `"dump": "session.dump"`,
		"module":         `"module": "syscollector"`,
		"option":         `"option": "Sync"`,
		"indices":        `"indices": ["i"]`,
		"checksum":       `"checksum": "correct"`,
		"raw":            `"raw": "garbage"`,
		"global_version": `"global_version": 1`,
		"feed_offset":    `"feed_offset": 1`,
	}
	for name, field := range fields {
		body := `{
  "name": "t", "mode": "agent",
  "lanes": {"main": [{"kind": "crl", ` + field + `}]},
  "fleets": [{"name": "f", "agents": 1, "first_id": 1, "lanes": ["main"]}]
}`
		if _, err := loadFromLiteral(t, body); err == nil || !strings.Contains(err.Error(), "crl only takes the timing fields") {
			t.Errorf("a crl step carrying %s must be refused, got %v", name, err)
		}
	}
}
