// Package metrics is a tiny dependency-free Prometheus registry: labelled
// counters, gauges (set or computed at scrape time) and fixed-bucket
// histograms, rendered in the Prometheus text exposition format.
package metrics

import (
	"fmt"
	"io"
	"sort"
	"strings"
	"sync"
)

// Default is the process-wide registry used by all EasyAGW packages.
var Default = NewRegistry()

type kind int

const (
	kindCounter kind = iota
	kindGauge
	kindHistogram
)

// DefaultBuckets are latency buckets in seconds.
var DefaultBuckets = []float64{0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10}

type family struct {
	name    string
	help    string
	kind    kind
	labels  []string
	buckets []float64
	mu      sync.Mutex
	series  map[string]*series
}

type series struct {
	labelValues []string
	value       float64
	counts      []uint64 // histogram bucket counts (non-cumulative)
	sum         float64
	n           uint64
}

type gaugeFunc struct {
	name    string
	help    string
	fn      func() []Sample
	counter bool // rendered as a counter (a monotonic value read at scrape time)
}

// Sample is one labelled value returned by a gauge function.
type Sample struct {
	Labels map[string]string
	Value  float64
}

// Registry holds metric families.
type Registry struct {
	mu       sync.Mutex
	families map[string]*family
	funcs    map[string]*gaugeFunc
}

// NewRegistry returns an empty registry.
func NewRegistry() *Registry {
	return &Registry{families: map[string]*family{}, funcs: map[string]*gaugeFunc{}}
}

func (r *Registry) get(name, help string, k kind, labels []string, buckets []float64) *family {
	r.mu.Lock()
	defer r.mu.Unlock()
	f, ok := r.families[name]
	if !ok {
		f = &family{name: name, help: help, kind: k, labels: labels, buckets: buckets, series: map[string]*series{}}
		r.families[name] = f
	}
	return f
}

// Counter is a monotonically increasing labelled value.
type Counter struct{ f *family }

// Gauge is a settable labelled value.
type Gauge struct{ f *family }

// Histogram observes values into fixed buckets.
type Histogram struct{ f *family }

// NewCounter registers (or returns) a counter family.
func (r *Registry) NewCounter(name, help string, labels ...string) *Counter {
	return &Counter{r.get(name, help, kindCounter, labels, nil)}
}

// NewGauge registers (or returns) a gauge family.
func (r *Registry) NewGauge(name, help string, labels ...string) *Gauge {
	return &Gauge{r.get(name, help, kindGauge, labels, nil)}
}

// NewHistogram registers (or returns) a histogram family (buckets nil = DefaultBuckets).
func (r *Registry) NewHistogram(name, help string, buckets []float64, labels ...string) *Histogram {
	if buckets == nil {
		buckets = DefaultBuckets
	}
	return &Histogram{r.get(name, help, kindHistogram, labels, buckets)}
}

// NewGaugeFunc registers a gauge whose samples are computed at scrape time.
func (r *Registry) NewGaugeFunc(name, help string, fn func() []Sample) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.funcs[name] = &gaugeFunc{name: name, help: help, fn: fn}
}

// NewCounterFunc registers a counter whose samples are read at scrape time
// (for example a kernel interface's statistics).
func (r *Registry) NewCounterFunc(name, help string, fn func() []Sample) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.funcs[name] = &gaugeFunc{name: name, help: help, fn: fn, counter: true}
}

func (f *family) at(values []string) *series {
	if len(values) != len(f.labels) {
		panic(fmt.Sprintf("metrics: %s expects %d label values, got %d", f.name, len(f.labels), len(values)))
	}
	key := strings.Join(values, "\xff")
	s, ok := f.series[key]
	if !ok {
		s = &series{labelValues: append([]string(nil), values...)}
		if f.kind == kindHistogram {
			s.counts = make([]uint64, len(f.buckets))
		}
		f.series[key] = s
	}
	return s
}

// Inc adds 1.
func (c *Counter) Inc(labelValues ...string) { c.Add(1, labelValues...) }

// Add adds v (v must be >= 0).
func (c *Counter) Add(v float64, labelValues ...string) {
	if v < 0 {
		return
	}
	c.f.mu.Lock()
	c.f.at(labelValues).value += v
	c.f.mu.Unlock()
}

// Set sets the gauge.
func (g *Gauge) Set(v float64, labelValues ...string) {
	g.f.mu.Lock()
	g.f.at(labelValues).value = v
	g.f.mu.Unlock()
}

// Reset removes all series of the gauge.
func (g *Gauge) Reset() {
	g.f.mu.Lock()
	g.f.series = map[string]*series{}
	g.f.mu.Unlock()
}

// Observe records one value.
func (h *Histogram) Observe(v float64, labelValues ...string) {
	h.f.mu.Lock()
	s := h.f.at(labelValues)
	s.sum += v
	s.n++
	for i, b := range h.f.buckets {
		if v <= b {
			s.counts[i]++
			break
		}
	}
	h.f.mu.Unlock()
}

// Value returns the current value of a counter or gauge series (0 if absent).
func (r *Registry) Value(name string, labelValues ...string) float64 {
	r.mu.Lock()
	f := r.families[name]
	r.mu.Unlock()
	if f == nil {
		return 0
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if s, ok := f.series[strings.Join(labelValues, "\xff")]; ok {
		return s.value
	}
	return 0
}

// HistogramCount returns the observation count of a histogram series.
func (r *Registry) HistogramCount(name string, labelValues ...string) uint64 {
	r.mu.Lock()
	f := r.families[name]
	r.mu.Unlock()
	if f == nil {
		return 0
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if s, ok := f.series[strings.Join(labelValues, "\xff")]; ok {
		return s.n
	}
	return 0
}

func escape(v string) string {
	v = strings.ReplaceAll(v, `\`, `\\`)
	v = strings.ReplaceAll(v, "\n", `\n`)
	return strings.ReplaceAll(v, `"`, `\"`)
}

func labelString(names, values []string, extra ...string) string {
	var parts []string
	for i, n := range names {
		parts = append(parts, fmt.Sprintf(`%s="%s"`, n, escape(values[i])))
	}
	parts = append(parts, extra...)
	if len(parts) == 0 {
		return ""
	}
	return "{" + strings.Join(parts, ",") + "}"
}

// WriteText renders the registry in Prometheus text format, sorted by name.
func (r *Registry) WriteText(w io.Writer) error {
	r.mu.Lock()
	names := make([]string, 0, len(r.families)+len(r.funcs))
	for n := range r.families {
		names = append(names, n)
	}
	for n := range r.funcs {
		names = append(names, n)
	}
	r.mu.Unlock()
	sort.Strings(names)
	for _, name := range names {
		r.mu.Lock()
		f, gf := r.families[name], r.funcs[name]
		r.mu.Unlock()
		if gf != nil {
			typ := "gauge"
			if gf.counter {
				typ = "counter"
			}
			if _, err := fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s %s\n", gf.name, gf.help, gf.name, typ); err != nil {
				return err
			}
			samples := gf.fn()
			for _, s := range samples {
				keys := make([]string, 0, len(s.Labels))
				for k := range s.Labels {
					keys = append(keys, k)
				}
				sort.Strings(keys)
				vals := make([]string, len(keys))
				for i, k := range keys {
					vals[i] = s.Labels[k]
				}
				if _, err := fmt.Fprintf(w, "%s%s %g\n", gf.name, labelString(keys, vals), s.Value); err != nil {
					return err
				}
			}
			continue
		}
		typ := map[kind]string{kindCounter: "counter", kindGauge: "gauge", kindHistogram: "histogram"}[f.kind]
		if _, err := fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s %s\n", f.name, f.help, f.name, typ); err != nil {
			return err
		}
		f.mu.Lock()
		keys := make([]string, 0, len(f.series))
		for k := range f.series {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		var err error
		for _, k := range keys {
			s := f.series[k]
			if f.kind != kindHistogram {
				_, err = fmt.Fprintf(w, "%s%s %g\n", f.name, labelString(f.labels, s.labelValues), s.value)
			} else {
				var cum uint64
				for i, b := range f.buckets {
					cum += s.counts[i]
					if _, err = fmt.Fprintf(w, "%s_bucket%s %d\n", f.name, labelString(f.labels, s.labelValues, fmt.Sprintf(`le="%g"`, b)), cum); err != nil {
						break
					}
				}
				if err == nil {
					_, err = fmt.Fprintf(w, "%s_bucket%s %d\n%s_sum%s %g\n%s_count%s %d\n",
						f.name, labelString(f.labels, s.labelValues, `le="+Inf"`), s.n,
						f.name, labelString(f.labels, s.labelValues), s.sum,
						f.name, labelString(f.labels, s.labelValues), s.n)
				}
			}
			if err != nil {
				break
			}
		}
		f.mu.Unlock()
		if err != nil {
			return err
		}
	}
	return nil
}
