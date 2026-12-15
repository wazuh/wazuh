package verdict

import (
	"strings"
	"testing"

	"github.com/wazuh/wazuh/tools/manager_benchmark/tool_simulator/internal/metrics"
	"github.com/wazuh/wazuh/tools/manager_benchmark/tool_simulator/internal/scenario"
)

func TestCrlCountersReadTheirOwnFields(t *testing.T) {
	exp := &scenario.Expected{Crl: map[string]scenario.Assertion{
		"sent": {"eq": 10}, "s200": {"eq": 1}, "s404": {"eq": 2}, "s429": {"eq": 3}, "other": {"eq": 4},
	}}
	if err := Validate(exp); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	if n := Count(exp); n != 5 {
		t.Errorf("Count = %d, want 5", n)
	}

	c := metrics.Counters{CrlSent: 10, Crl200: 1, Crl404: 2, Crl429: 3, CrlOther: 4}
	res := Evaluate(exp, c)
	if !res.Passed || res.Checked != 5 {
		t.Errorf("Evaluate = %+v, want passed with 5 checks", res)
	}

	c.Crl404 = 7
	res = Evaluate(exp, c)
	if res.Passed || len(res.Failures) != 1 || !strings.Contains(res.Failures[0], "crl.s404") {
		t.Errorf("Evaluate with Crl404=7 = %+v, want one failure naming crl.s404", res)
	}

	bad := &scenario.Expected{Crl: map[string]scenario.Assertion{"s503": {"eq": 0}}}
	if err := Validate(bad); err == nil || !strings.Contains(err.Error(), "s503") {
		t.Errorf("crl.s503 must be refused as an unknown counter, got %v", err)
	}
}
