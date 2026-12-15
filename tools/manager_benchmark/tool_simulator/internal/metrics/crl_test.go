package metrics

import (
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestRecordCrlRoutesEachStatus(t *testing.T) {
	r := NewRegistry([]string{"linux"}, []string{"crl"})
	for _, status := range []int{200, 404, 429, 503} {
		r.RecordCrl("linux", "crl", status, 1000)
	}
	c := r.GlobalSnapshot().C
	if c.CrlSent != 4 || c.Crl200 != 1 || c.Crl404 != 1 || c.Crl429 != 1 || c.CrlOther != 1 {
		t.Errorf("Crl counters = sent %d, 200 %d, 404 %d, 429 %d, other %d; want 4,1,1,1,1",
			c.CrlSent, c.Crl200, c.Crl404, c.Crl429, c.CrlOther)
	}
	if c.CacertsSent+c.Cacerts200+c.Cacerts404+c.Cacerts503+c.Cacerts429+c.CacertsOther != 0 {
		t.Errorf("a Cacerts counter moved: %+v", c)
	}
}

func TestRecordCrlKeeps429OutOfPercentiles(t *testing.T) {
	r := NewRegistry([]string{"linux"}, []string{"crl"})
	r.RecordCrl("linux", "crl", 200, 1000)
	for i := 0; i < 3; i++ {
		r.RecordCrl("linux", "crl", 429, 5)
	}
	if n := r.GlobalSnapshot().Hists["crl"].Count; n != 1 {
		t.Errorf("crl histogram has %d samples, want 1", n)
	}
}

func TestCrlColumnsMatchTheirCounters(t *testing.T) {
	r := NewRegistry([]string{"linux"}, []string{"crl"})
	r.global.c = Counters{CrlSent: 11, Crl200: 12, Crl404: 13, Crl429: 14, CrlOther: 15}
	r.global.hists["crl"].Observe(2000)
	r.global.hists["cacerts"].Observe(9000)

	path := t.TempDir() + "/bench.csv"
	w, err := NewCSVWriter(path, "agent", r, time.Now(), func() int { return 0 })
	if err != nil {
		t.Fatal(err)
	}
	w.writeRow()
	w.file.Close()

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) != 2 {
		t.Fatalf("want header and one row, got %d lines", len(lines))
	}
	header, row := strings.Split(lines[0], ","), strings.Split(lines[1], ",")
	if len(header) != len(row) {
		t.Fatalf("header has %d columns, row %d fields", len(header), len(row))
	}
	col := map[string]string{}
	for i, name := range header {
		col[name] = row[i]
	}
	for name, want := range map[string]string{
		"crl_sent": "11", "crl_200": "12", "crl_404": "13", "crl_429": "14", "crl_other": "15",
	} {
		if col[name] != want {
			t.Errorf("%s = %q, want %q", name, col[name], want)
		}
	}
	for _, name := range []string{"crl_latency_ms_p50", "crl_latency_ms_p99"} {
		got, err := strconv.ParseFloat(col[name], 64)
		if err != nil || got < 1.5 || got > 2.5 {
			t.Errorf("%s = %q, want about 2.0 (the crl histogram, not cacerts)", name, col[name])
		}
	}

	blk, ok := bucketJSON(r.GlobalSnapshot())["crl"].(map[string]any)
	if !ok {
		t.Fatal("totals has no crl block")
	}
	want := map[string]uint64{"sent": 11, "s200": 12, "s404": 13, "s429": 14, "other": 15}
	if len(blk) != len(want) {
		t.Errorf("crl block has %d keys, want %d: %v", len(blk), len(want), blk)
	}
	for k, v := range want {
		if blk[k] != v {
			t.Errorf("crl.%s = %v, want %d", k, blk[k], v)
		}
	}
}
