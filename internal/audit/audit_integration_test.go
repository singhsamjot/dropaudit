package audit

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/singhsamjot/dropaudit/internal/capture"
	"github.com/singhsamjot/dropaudit/internal/collector"
	"github.com/singhsamjot/dropaudit/internal/config"
)

func TestHealthFilterDropsOnlyTheHealthSpan(t *testing.T) {
	report := runFixture(t, "health-filter", nil)
	got := bySpan(report)
	health := got["1111111111111111"]
	if health.Result != ResultDropped || health.Processor != "filter/health" {
		t.Fatalf("health span = %+v", health)
	}
	if health.Condition != `attributes["http.route"] == "/health"` {
		t.Fatalf("health condition = %q", health.Condition)
	}
	cart := got["2222222222222222"]
	if cart.Result != ResultExported {
		t.Fatalf("sibling span = %+v", cart)
	}
}

func TestTailSamplingDropIsSeparateFromFilterDrop(t *testing.T) {
	report := runFixture(t, "tail-and-filter", nil)
	got := bySpan(report)
	health := got["1111111111111111"]
	if health.Result != ResultDropped || health.Processor != "filter/health" || health.Cause != CauseFilter {
		t.Fatalf("health span = %+v", health)
	}
	ok := got["3333333333333333"]
	if ok.Result != ResultDropped || ok.Processor != "tail_sampling" || ok.Cause != CauseTailSampling {
		t.Fatalf("tail-sampled span = %+v", ok)
	}
	if ok.Processor == health.Processor {
		t.Fatal("tail-sampling drop was reported as the filter drop")
	}
	if ok.Policy != "" {
		t.Fatalf("policy %q was named, but this Collector release does not report a policy for a dropped trace", ok.Policy)
	}
	fail := got["4444444444444444"]
	if fail.Result != ResultExported {
		t.Fatalf("error span = %+v", fail)
	}
}

func TestProbabilisticDropIsReportedAsADecision(t *testing.T) {
	bin := requireCollector(t)
	dir := t.TempDir()
	cfg := filepath.Join(dir, "collector.yaml")
	body := `
receivers:
  otlp:
    protocols:
      http:
processors:
  probabilistic_sampler:
    sampling_percentage: 0
exporters:
  debug:
service:
  pipelines:
    traces:
      receivers: [otlp]
      processors: [probabilistic_sampler]
      exporters: [debug]
`
	if err := os.WriteFile(cfg, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	report, err := Run(context.Background(), Options{
		ConfigPath:  cfg,
		CapturePath: filepath.Join("..", "..", "fixtures", "health-filter", "capture.json"),
		Collector:   bin,
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, span := range report.Spans {
		if span.Result != ResultDropped || span.Processor != "probabilistic_sampler" || span.Cause != CauseDecision {
			t.Fatalf("span = %+v", span)
		}
	}
}

func TestMemoryLimiterRefusalIsPressure(t *testing.T) {
	bin := requireCollector(t)
	dir := t.TempDir()
	cfg := filepath.Join(dir, "collector.yaml")
	body := `
receivers:
  otlp:
    protocols:
      http:
processors:
  memory_limiter:
    check_interval: 100ms
    limit_mib: 40
    spike_limit_mib: 20
exporters:
  debug:
service:
  pipelines:
    traces:
      receivers: [otlp]
      processors: [memory_limiter]
      exporters: [debug]
`
	if err := os.WriteFile(cfg, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	report, err := Run(context.Background(), Options{
		ConfigPath:  cfg,
		CapturePath: filepath.Join("..", "..", "fixtures", "health-filter", "capture.json"),
		Collector:   bin,
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, span := range report.Spans {
		if span.Result != ResultDropped || span.Cause != CausePressure {
			t.Fatalf("span = %+v", span)
		}
		if span.Processor != "memory_limiter" {
			t.Fatalf("processor = %q", span.Processor)
		}
	}
}

func TestRoutedSpanIsExportedByTheDestinationPipeline(t *testing.T) {
	report := runFixture(t, "route-export", nil)
	got := bySpan(report)
	health := got["1111111111111111"]
	if health.Result != ResultExported {
		t.Fatalf("routed span = %+v", health)
	}
	cart := got["2222222222222222"]
	if cart.Result != ResultExported {
		t.Fatalf("second routed span = %+v", cart)
	}
}

func TestUnmatchedSpanFollowsThePinnedCollectorExport(t *testing.T) {
	bin := requireCollector(t)
	root := filepath.Join("..", "..", "fixtures", "route-unmatched")
	pipe, err := config.Load(filepath.Join(root, "collector.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	docs, spans, err := capture.Load(filepath.Join(root, "capture.json"))
	if err != nil {
		t.Fatal(err)
	}
	payloads := make([][]byte, len(docs))
	for i, doc := range docs {
		payloads[i] = doc
	}
	full, err := collector.ReplayRouting(context.Background(), bin, pipe, collector.RoutingPlan{
		InputCount: len(pipe.Routing.InputProcessors),
		DestCount:  pipe.Routing.FullDestCounts(),
	}, payloads)
	if err != nil {
		t.Fatal(err)
	}
	report := runFixture(t, "route-unmatched", nil)
	got := bySpan(report)
	health := got["1111111111111111"]
	if health.Result != ResultExported {
		t.Fatalf("matched span = %+v", health)
	}
	cart := got["2222222222222222"]
	var cartKey string
	for _, span := range spans {
		if span.SpanID == "2222222222222222" {
			cartKey = span.TraceID + "/" + span.SpanID
		}
	}
	_, exported := full.Exported[cartKey]
	if exported {
		if cart.Result != ResultExported {
			t.Fatalf("unmatched span was exported by the pinned Collector and reported as %+v", cart)
		}
		return
	}
	if cart.Result != ResultDropped {
		t.Fatalf("unmatched span was omitted by the pinned Collector and reported as %+v", cart)
	}
	if cart.Processor != "routing" {
		t.Fatalf("unmatched drop named %q, want the routing connector", cart.Processor)
	}
}

func TestUnmatchedSpanWithDefaultPipelinesIsExported(t *testing.T) {
	report := runFixture(t, "route-default", nil)
	got := bySpan(report)
	health := got["1111111111111111"]
	if health.Result != ResultExported {
		t.Fatalf("matched span = %+v", health)
	}
	cart := got["2222222222222222"]
	if cart.Result != ResultExported {
		t.Fatalf("default-pipeline span = %+v", cart)
	}
}

func TestDestinationFilterIsNamedInsteadOfTheRouter(t *testing.T) {
	report := runFixture(t, "route-dest-filter", nil)
	got := bySpan(report)
	health := got["1111111111111111"]
	if health.Result != ResultDropped || health.Processor != "filter/health" {
		t.Fatalf("destination drop = %+v", health)
	}
	if health.Processor == "routing" {
		t.Fatal("destination filter drop was reported as the router")
	}
	if health.Condition != `attributes["http.route"] == "/health"` {
		t.Fatalf("destination filter condition = %q", health.Condition)
	}
	cart := got["2222222222222222"]
	if cart.Result != ResultExported {
		t.Fatalf("default-pipeline span = %+v", cart)
	}
}

func TestAbsentSpanIsNotBlamedOnTheCollector(t *testing.T) {
	report := runFixture(t, "absent-span", []string{"ffffffffffffffff"})
	if len(report.Spans) != 1 {
		t.Fatalf("spans = %+v", report.Spans)
	}
	got := report.Spans[0]
	if got.Result != ResultNotInCapture {
		t.Fatalf("absent span = %+v", got)
	}
	if got.Processor != "" || got.Cause != "" {
		t.Fatalf("absent span was blamed on the Collector: %+v", got)
	}
}

func runFixture(t *testing.T, name string, spanIDs []string) *Report {
	t.Helper()
	bin := requireCollector(t)
	root := filepath.Join("..", "..", "fixtures", name)
	report, err := Run(context.Background(), Options{
		ConfigPath:  filepath.Join(root, "collector.yaml"),
		CapturePath: filepath.Join(root, "capture.json"),
		SpanIDs:     spanIDs,
		Collector:   bin,
	})
	if err != nil {
		t.Fatal(err)
	}
	return report
}

func requireCollector(t *testing.T) *collector.Binary {
	t.Helper()
	bin, err := collector.Resolve("")
	if err != nil {
		if os.Getenv("DROPAUDIT_REQUIRE_COLLECTOR") == "1" {
			t.Fatal(err)
		}
		t.Skip(err)
	}
	return bin
}

func bySpan(report *Report) map[string]SpanResult {
	out := map[string]SpanResult{}
	for _, span := range report.Spans {
		out[span.SpanID] = span
	}
	return out
}
