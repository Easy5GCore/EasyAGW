package metrics

import (
	"strings"
	"testing"
)

func TestCounterGaugeHistogramText(t *testing.T) {
	r := NewRegistry()
	c := r.NewCounter("agw_eap_total", "EAP results", "result", "cause")
	c.Inc("success", "")
	c.Inc("success", "")
	c.Add(3, "failure", `bad "x"`)
	g := r.NewGauge("agw_sessions", "sessions")
	g.Set(4)
	h := r.NewHistogram("agw_der_seconds", "DER latency", []float64{0.1, 1})
	h.Observe(0.05)
	h.Observe(0.5)
	h.Observe(5)
	r.NewGaugeFunc("agw_up", "up", func() []Sample { return []Sample{{Labels: map[string]string{"a": "b"}, Value: 1}} })

	if got := r.Value("agw_eap_total", "success", ""); got != 2 {
		t.Fatalf("counter = %v", got)
	}
	if got := r.HistogramCount("agw_der_seconds"); got != 3 {
		t.Fatalf("hist count = %v", got)
	}
	var sb strings.Builder
	if err := r.WriteText(&sb); err != nil {
		t.Fatal(err)
	}
	out := sb.String()
	for _, want := range []string{
		"# TYPE agw_eap_total counter",
		`agw_eap_total{result="success",cause=""} 2`,
		`agw_eap_total{result="failure",cause="bad \"x\""} 3`,
		"agw_sessions 4",
		`agw_der_seconds_bucket{le="0.1"} 1`,
		`agw_der_seconds_bucket{le="1"} 2`,
		`agw_der_seconds_bucket{le="+Inf"} 3`,
		"agw_der_seconds_count 3",
		`agw_up{a="b"} 1`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
}

func TestNegativeCounterIgnoredAndLabelMismatchPanics(t *testing.T) {
	r := NewRegistry()
	c := r.NewCounter("x_total", "x", "a")
	c.Add(-1, "v")
	if r.Value("x_total", "v") != 0 {
		t.Fatal("negative add applied")
	}
	defer func() {
		if recover() == nil {
			t.Fatal("expected panic on label mismatch")
		}
	}()
	c.Inc()
}

func TestCounterFuncRendersAsCounter(t *testing.T) {
	r := NewRegistry()
	r.NewCounterFunc("x_bytes_total", "x", func() []Sample { return []Sample{{Labels: map[string]string{"direction": "rx"}, Value: 7}} })
	var sb strings.Builder
	if err := r.WriteText(&sb); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(sb.String(), "# TYPE x_bytes_total counter") || !strings.Contains(sb.String(), `x_bytes_total{direction="rx"} 7`) {
		t.Fatal(sb.String())
	}
}
