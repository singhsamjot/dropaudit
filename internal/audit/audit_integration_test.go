package audit

import (
	"context"
	"os"
	"path/filepath"
	"strings"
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

func TestDuplicateSpanIdentityFilterDoesNotReportTheDroppedSpanExported(t *testing.T) {
	report := runFixture(t, "duplicate-span-identity-filter", nil)
	if len(report.Spans) != 2 {
		t.Fatalf("spans = %+v", report.Spans)
	}
	health := spanByName(report, "GET /health")
	if health.Result != ResultDropped || health.Processor != "filter/health" {
		t.Fatalf("health span = %+v", health)
	}
	if health.Result == ResultExported {
		t.Fatal("dropped health span was reported as exported")
	}
	if health.Condition != `attributes["http.route"] == "/health"` {
		t.Fatalf("health condition = %q", health.Condition)
	}
	pay := spanByName(report, "GET /pay")
	if pay.Result != ResultExported {
		t.Fatalf("pay span = %+v", pay)
	}
	if pay.SpanID != "1111111111111111" || health.SpanID != "1111111111111111" {
		t.Fatalf("span ids health=%q pay=%q", health.SpanID, pay.SpanID)
	}
}

func TestDuplicateSpanIdentityFilterSpanIDExplainsBothCaptureSpans(t *testing.T) {
	report := runFixture(t, "duplicate-span-identity-filter", []string{"1111111111111111"})
	if len(report.Spans) != 2 {
		t.Fatalf("spans = %+v", report.Spans)
	}
	health := spanByName(report, "GET /health")
	if health.Result != ResultDropped || health.Processor != "filter/health" {
		t.Fatalf("health span = %+v", health)
	}
	pay := spanByName(report, "GET /pay")
	if pay.Result != ResultExported {
		t.Fatalf("pay span = %+v", pay)
	}
}

func TestDuplicateSpanIdentityRouteDoesNotReportTheHealthSpanExportedFromOther(t *testing.T) {
	report := runFixture(t, "duplicate-span-identity-route", nil)
	if len(report.Spans) != 2 {
		t.Fatalf("spans = %+v", report.Spans)
	}
	health := spanByName(report, "GET /health")
	if health.Result != ResultDropped || health.Processor != "filter/health" {
		t.Fatalf("health span = %+v", health)
	}
	if destByName(health, "traces/health").Result != ResultDropped {
		t.Fatalf("health destinations = %+v", health.Destinations)
	}
	if destByName(health, "traces/other").Result != "" {
		t.Fatalf("health span was named on traces/other: %+v", health.Destinations)
	}
	if destByName(health, "traces/other").Result == ResultExported {
		t.Fatal("dropped health span was reported exported from traces/other")
	}
	pay := spanByName(report, "GET /pay")
	assertDestinations(t, pay, ResultExported, map[string]string{
		"traces/other": ResultExported,
	})
	if destByName(pay, "traces/health").Result != "" {
		t.Fatalf("pay span was named on traces/health: %+v", pay.Destinations)
	}
}

func TestDefaultGroupByTraceHoldKeepsBothSpansExported(t *testing.T) {
	report := runFixture(t, "groupbytrace", nil)
	got := bySpan(report)
	health := got["1111111111111111"]
	if health.Result != ResultExported {
		t.Fatalf("health span = %+v", health)
	}
	cart := got["2222222222222222"]
	if cart.Result != ResultExported {
		t.Fatalf("sibling span = %+v", cart)
	}
}

func TestGroupByTraceThenHealthFilterNamesTheFilter(t *testing.T) {
	report := runFixture(t, "groupbytrace-filter", nil)
	got := bySpan(report)
	health := got["1111111111111111"]
	if health.Result != ResultDropped || health.Processor != "filter/health" {
		t.Fatalf("health span = %+v", health)
	}
	if health.Condition != `attributes["http.route"] == "/health"` {
		t.Fatalf("health condition = %q", health.Condition)
	}
	if health.Processor == "groupbytrace" {
		t.Fatal("health filter drop was reported as groupbytrace")
	}
	cart := got["2222222222222222"]
	if cart.Result != ResultExported {
		t.Fatalf("sibling span = %+v", cart)
	}
}

func TestDestinationGroupByTraceHoldKeepsTheHealthSpanExported(t *testing.T) {
	report := runFixture(t, "groupbytrace-route", nil)
	got := bySpan(report)
	health := got["1111111111111111"]
	assertDestinations(t, health, ResultExported, map[string]string{
		"traces/health": ResultExported,
	})
	if destByName(health, "traces/other").Result != "" {
		t.Fatalf("health span was named on traces/other: %+v", health.Destinations)
	}
	cart := got["2222222222222222"]
	assertDestinations(t, cart, ResultExported, map[string]string{
		"traces/other": ResultExported,
	})
}

func TestGroupByTraceWaitDurationKeepsBothSpansExported(t *testing.T) {
	cases := []struct {
		name string
		wait string
	}{
		{name: "one-second", wait: "1s"},
		{name: "one-hundred-ms", wait: "100ms"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			bin := requireCollector(t)
			dir := t.TempDir()
			cfg := filepath.Join(dir, "collector.yaml")
			body := `
receivers:
  otlp:
    protocols:
      http:
processors:
  groupbytrace:
    wait_duration: ` + tc.wait + `
exporters:
  debug:
service:
  pipelines:
    traces:
      receivers: [otlp]
      processors: [groupbytrace]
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
			got := bySpan(report)
			health := got["1111111111111111"]
			if health.Result != ResultExported {
				t.Fatalf("health span = %+v", health)
			}
			cart := got["2222222222222222"]
			if cart.Result != ResultExported {
				t.Fatalf("sibling span = %+v", cart)
			}
		})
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

func TestCopyRouteNamesEveryExportingDestination(t *testing.T) {
	report := runFixture(t, "route-copy", nil)
	got := bySpan(report)
	assertDestinations(t, got["1111111111111111"], ResultExported, map[string]string{
		"traces/other": ResultExported,
		"traces/prod":  ResultExported,
	})
	assertDestinations(t, got["2222222222222222"], ResultExported, map[string]string{
		"traces/high-latency": ResultExported,
		"traces/prod":         ResultExported,
	})
	assertDestinations(t, got["3333333333333333"], ResultExported, map[string]string{
		"traces/other": ResultExported,
	})
	assertDestinations(t, got["4444444444444444"], ResultExported, map[string]string{
		"traces/high-latency": ResultExported,
	})
}

func TestCopyRouteDestinationDropIsNamedBesideTheOtherExport(t *testing.T) {
	report := runFixture(t, "route-copy-dest-filter", nil)
	got := bySpan(report)
	health := got["1111111111111111"]
	if health.Result != ResultPartial {
		t.Fatalf("prod health span = %+v", health)
	}
	prod := destByName(health, "traces/prod")
	if prod.Result != ResultDropped || prod.Processor != "filter/health" {
		t.Fatalf("prod destination = %+v", prod)
	}
	if prod.Condition != `attributes["http.route"] == "/health"` {
		t.Fatalf("prod filter condition = %q", prod.Condition)
	}
	other := destByName(health, "traces/other")
	if other.Result != ResultExported {
		t.Fatalf("other destination = %+v", other)
	}
	cart := got["2222222222222222"]
	assertDestinations(t, cart, ResultExported, map[string]string{
		"traces/other": ResultExported,
		"traces/prod":  ResultExported,
	})
}

func TestRouteNamingTwoPipelinesFollowsThePinnedCollector(t *testing.T) {
	bin := requireCollector(t)
	root := filepath.Join("..", "..", "fixtures", "route-two-pipelines")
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
	report := runFixture(t, "route-two-pipelines", nil)
	got := bySpan(report)
	for _, span := range spans {
		result := got[span.SpanID]
		want := map[string]string{}
		key := span.TraceID + "/" + span.SpanID
		for _, dest := range pipe.Routing.Destinations {
			if _, ok := full.ExportedByPipeline[dest.Name][key]; ok {
				want[dest.Name] = ResultExported
			}
		}
		if len(want) == 0 {
			if result.Result != ResultDropped {
				t.Fatalf("span %s was omitted by the pinned Collector and reported as %+v", span.SpanID, result)
			}
			continue
		}
		assertDestinations(t, result, ResultExported, want)
	}
}

func TestCopyDropIsNamedEvenWhenAnotherDestinationExports(t *testing.T) {
	report := runFixture(t, "route-copy-drop", nil)
	got := bySpan(report)
	health := got["1111111111111111"]
	if health.Result != ResultPartial {
		t.Fatalf("copied health span = %+v", health)
	}
	drop := destByName(health, "traces/drop")
	if drop.Result != ResultDropped || drop.Processor != "filter/health" {
		t.Fatalf("drop destination = %+v", drop)
	}
	if drop.Condition != `attributes["http.route"] == "/health"` {
		t.Fatalf("drop filter condition = %q", drop.Condition)
	}
	keep := destByName(health, "traces/keep")
	if keep.Result != ResultExported {
		t.Fatalf("keep destination = %+v", keep)
	}
	cart := got["2222222222222222"]
	assertDestinations(t, cart, ResultExported, map[string]string{
		"traces/keep": ResultExported,
	})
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

func TestTracesSpanIDRewriteIsNotADrop(t *testing.T) {
	report := runFixture(t, "traces-span-id-rewrite", nil)
	got := bySpan(report)
	health := got["1111111111111111"]
	if health.Result != ResultRewritten {
		t.Fatalf("health span = %+v", health)
	}
	if health.Result == ResultDropped {
		t.Fatal("rewritten health span was reported as dropped")
	}
	if health.Processor != "transform/spanid" {
		t.Fatalf("rewrite processor = %q", health.Processor)
	}
	if health.Cause != CauseRewrite {
		t.Fatalf("rewrite cause = %q", health.Cause)
	}
	if health.Detail != "span=aaaaaaaaaaaaaaaa" {
		t.Fatalf("rewritten identity = %q", health.Detail)
	}
	if health.SpanID != "1111111111111111" {
		t.Fatalf("capture span id was replaced: %+v", health)
	}
	cart := got["2222222222222222"]
	if cart.Result != ResultExported {
		t.Fatalf("sibling span = %+v", cart)
	}
}

func TestRewrittenExportSpanIDStaysNotInCapture(t *testing.T) {
	report := runFixture(t, "traces-span-id-rewrite", []string{"aaaaaaaaaaaaaaaa"})
	if len(report.Spans) != 1 {
		t.Fatalf("spans = %+v", report.Spans)
	}
	got := report.Spans[0]
	if got.Result != ResultNotInCapture {
		t.Fatalf("rewritten export span id = %+v", got)
	}
	if got.Processor != "" || got.Cause != "" {
		t.Fatalf("rewritten export span id was blamed on the Collector: %+v", got)
	}
}

func TestTracesTraceIDRewriteIsNotADrop(t *testing.T) {
	report := runFixture(t, "traces-trace-id-rewrite", nil)
	got := bySpan(report)
	health := got["1111111111111111"]
	if health.Result != ResultRewritten {
		t.Fatalf("health span = %+v", health)
	}
	if health.Processor != "transform/traceid" {
		t.Fatalf("rewrite processor = %q", health.Processor)
	}
	if health.Detail != "trace=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" {
		t.Fatalf("rewritten identity = %q", health.Detail)
	}
	if health.TraceID != "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" {
		t.Fatalf("capture trace id was replaced: %+v", health)
	}
	cart := got["2222222222222222"]
	if cart.Result != ResultExported {
		t.Fatalf("sibling span = %+v", cart)
	}
}

func TestTracesDestinationRewriteIsNotADrop(t *testing.T) {
	report := runFixture(t, "traces-route-dest-rewrite", nil)
	got := bySpan(report)
	health := got["1111111111111111"]
	if health.Result != ResultRewritten {
		t.Fatalf("health span = %+v", health)
	}
	if health.Result == ResultDropped {
		t.Fatal("rewritten health span was reported as dropped")
	}
	if health.Processor != "transform/dest" {
		t.Fatalf("rewrite processor = %q", health.Processor)
	}
	if health.Detail != "span=aaaaaaaaaaaaaaaa" {
		t.Fatalf("rewritten identity = %q", health.Detail)
	}
	dest := destByName(health, "traces/health")
	if dest.Result != ResultRewritten {
		t.Fatalf("health destination = %+v", health.Destinations)
	}
	if dest.Processor != "transform/dest" {
		t.Fatalf("health rewrite processor = %q", dest.Processor)
	}
	if dest.Detail != "span=aaaaaaaaaaaaaaaa" {
		t.Fatalf("health destination rewritten identity = %q", dest.Detail)
	}
	if destByName(health, "traces/other").Result != "" {
		t.Fatalf("health span was named on traces/other: %+v", health.Destinations)
	}
	cart := got["2222222222222222"]
	if cart.Result != ResultExported {
		t.Fatalf("cart span = %+v", cart)
	}
	if destByName(cart, "traces/other").Result != ResultExported {
		t.Fatalf("cart destinations = %+v", cart.Destinations)
	}
}

func TestTracesRewriteThenFilterNamesTheFilter(t *testing.T) {
	report := runFixture(t, "traces-span-id-rewrite-filter", nil)
	got := bySpan(report)
	health := got["1111111111111111"]
	if health.Result != ResultDropped {
		t.Fatalf("health span = %+v", health)
	}
	if health.Processor != "filter/rewritten" {
		t.Fatalf("drop processor = %q", health.Processor)
	}
	if health.Processor == "transform/spanid" {
		t.Fatal("rewrite-then-filter drop named the rewriting processor")
	}
	if health.Condition != `span_id == SpanID(0xaaaaaaaaaaaaaaaa)` {
		t.Fatalf("filter condition = %q", health.Condition)
	}
	cart := got["2222222222222222"]
	if cart.Result != ResultExported {
		t.Fatalf("sibling span = %+v", cart)
	}
}

func TestTracesDestinationRewriteThenFilterNamesTheFilter(t *testing.T) {
	report := runFixture(t, "traces-route-dest-rewrite-filter", nil)
	got := bySpan(report)
	health := got["1111111111111111"]
	if health.Result != ResultDropped {
		t.Fatalf("health span = %+v", health)
	}
	if health.Processor != "filter/rewritten" {
		t.Fatalf("drop processor = %q", health.Processor)
	}
	if health.Processor == "transform/dest" {
		t.Fatal("destination rewrite-then-filter drop named the rewriting processor")
	}
	if health.Condition != `span_id == SpanID(0xaaaaaaaaaaaaaaaa)` {
		t.Fatalf("filter condition = %q", health.Condition)
	}
	dest := destByName(health, "traces/health")
	if dest.Result != ResultDropped || dest.Processor != "filter/rewritten" {
		t.Fatalf("health destination = %+v", dest)
	}
	if dest.Condition != `span_id == SpanID(0xaaaaaaaaaaaaaaaa)` {
		t.Fatalf("health filter condition = %q", dest.Condition)
	}
	cart := got["2222222222222222"]
	if cart.Result != ResultExported {
		t.Fatalf("cart span = %+v", cart)
	}
	if destByName(cart, "traces/other").Result != ResultExported {
		t.Fatalf("cart destinations = %+v", cart.Destinations)
	}
}

func TestTracesCollidingSpanIDRewriteIsNotADrop(t *testing.T) {
	report := runFixture(t, "traces-span-id-rewrite-collision", nil)
	got := bySpan(report)
	health := got["1111111111111111"]
	if health.Result != ResultRewritten {
		t.Fatalf("health span = %+v", health)
	}
	if health.Result == ResultDropped {
		t.Fatal("colliding rewritten health span was reported as dropped")
	}
	if health.Processor != "transform/spanid" {
		t.Fatalf("rewrite processor = %q", health.Processor)
	}
	if health.Cause != CauseRewrite {
		t.Fatalf("rewrite cause = %q", health.Cause)
	}
	if health.Detail != "span=2222222222222222  these spans now share an identity" {
		t.Fatalf("rewritten identity = %q", health.Detail)
	}
	if health.SpanID != "1111111111111111" {
		t.Fatalf("capture span id was replaced: %+v", health)
	}
	cart := got["2222222222222222"]
	if cart.Result != ResultExported {
		t.Fatalf("sibling span = %+v", cart)
	}
}

func TestTracesCollidingRewriteSpanIDStillExplainsTheCaptureSpan(t *testing.T) {
	report := runFixture(t, "traces-span-id-rewrite-collision", []string{"1111111111111111"})
	if len(report.Spans) != 1 {
		t.Fatalf("spans = %+v", report.Spans)
	}
	got := report.Spans[0]
	if got.Result != ResultRewritten || got.Processor != "transform/spanid" {
		t.Fatalf("capture health span = %+v", got)
	}
	cart := runFixture(t, "traces-span-id-rewrite-collision", []string{"2222222222222222"})
	if len(cart.Spans) != 1 {
		t.Fatalf("spans = %+v", cart.Spans)
	}
	if cart.Spans[0].Result != ResultExported || cart.Spans[0].Name != "GET /cart" {
		t.Fatalf("capture cart span = %+v", cart.Spans[0])
	}
}

func TestTracesDestinationCollidingRewriteIsNotADrop(t *testing.T) {
	report := runFixture(t, "traces-route-dest-rewrite-collision", nil)
	got := bySpan(report)
	health := got["1111111111111111"]
	if health.Result != ResultRewritten {
		t.Fatalf("health span = %+v", health)
	}
	if health.Result == ResultDropped {
		t.Fatal("destination colliding rewritten health span was reported as dropped")
	}
	if health.Processor != "transform/dest" {
		t.Fatalf("rewrite processor = %q", health.Processor)
	}
	if health.Detail != "span=2222222222222222  these spans now share an identity" {
		t.Fatalf("rewritten identity = %q", health.Detail)
	}
	dest := destByName(health, "traces/all")
	if dest.Result != ResultRewritten {
		t.Fatalf("health destination = %+v", health.Destinations)
	}
	if dest.Processor != "transform/dest" {
		t.Fatalf("health rewrite processor = %q", dest.Processor)
	}
	if dest.Detail != "span=2222222222222222  these spans now share an identity" {
		t.Fatalf("health destination rewritten identity = %q", dest.Detail)
	}
	cart := got["2222222222222222"]
	if cart.Result != ResultExported {
		t.Fatalf("cart span = %+v", cart)
	}
	if destByName(cart, "traces/all").Result != ResultExported {
		t.Fatalf("cart destinations = %+v", cart.Destinations)
	}
}

func TestTracesCollidingRewriteThenFilterNamesTheFilter(t *testing.T) {
	report := runFixture(t, "traces-span-id-rewrite-collision-filter", nil)
	got := bySpan(report)
	health := got["1111111111111111"]
	if health.Result != ResultDropped {
		t.Fatalf("health span = %+v", health)
	}
	if health.Processor != "filter/rewritten" {
		t.Fatalf("drop processor = %q", health.Processor)
	}
	if health.Processor == "transform/spanid" {
		t.Fatal("colliding rewrite-then-filter drop named the rewriting processor")
	}
	if health.Condition != `name == "GET /health"` {
		t.Fatalf("filter condition = %q", health.Condition)
	}
	cart := got["2222222222222222"]
	if cart.Result != ResultExported {
		t.Fatalf("sibling span = %+v", cart)
	}
}

func TestTracesCollidingRewriteThenRouteFollowsEachDestination(t *testing.T) {
	report := runFixture(t, "traces-span-id-rewrite-collision-route", nil)
	got := bySpan(report)
	health := got["1111111111111111"]
	if health.Result != ResultRewritten {
		t.Fatalf("health span = %+v", health)
	}
	if health.Processor != "transform/spanid" {
		t.Fatalf("rewrite processor = %q", health.Processor)
	}
	if health.Detail != "span=2222222222222222  these spans now share an identity" {
		t.Fatalf("rewritten identity = %q", health.Detail)
	}
	if destByName(health, "traces/health").Result != ResultExported {
		t.Fatalf("health destination = %+v", health.Destinations)
	}
	if destByName(health, "traces/other").Result != "" {
		t.Fatalf("health span was named on traces/other: %+v", health.Destinations)
	}
	cart := got["2222222222222222"]
	assertDestinations(t, cart, ResultExported, map[string]string{
		"traces/other": ResultExported,
	})
	if destByName(cart, "traces/health").Result != "" {
		t.Fatalf("cart span was named on traces/health: %+v", cart.Destinations)
	}
}

func TestTracesCollidingRewriteThenCopyDoesNotNameTheSiblingOnTheCopyDestination(t *testing.T) {
	report := runFixture(t, "traces-span-id-rewrite-collision-copy", nil)
	got := bySpan(report)
	health := got["1111111111111111"]
	if health.Result != ResultRewritten {
		t.Fatalf("health span = %+v", health)
	}
	if health.Processor != "transform/spanid" {
		t.Fatalf("rewrite processor = %q", health.Processor)
	}
	if destByName(health, "traces/health").Result != ResultExported {
		t.Fatalf("health copy destination = %+v", health.Destinations)
	}
	if destByName(health, "traces/other").Result != ResultExported {
		t.Fatalf("health default destination = %+v", health.Destinations)
	}
	if len(health.Destinations) != 2 {
		t.Fatalf("health destinations = %+v", health.Destinations)
	}
	cart := got["2222222222222222"]
	assertDestinations(t, cart, ResultExported, map[string]string{
		"traces/other": ResultExported,
	})
	if destByName(cart, "traces/health").Result != "" {
		t.Fatalf("cart span was named on traces/health: %+v", cart.Destinations)
	}
}

func TestTracesCollidingRewriteThenDestinationFilterNamesTheFilterForThatSpanOnly(t *testing.T) {
	report := runFixture(t, "traces-span-id-rewrite-collision-route-filter", nil)
	got := bySpan(report)
	health := got["1111111111111111"]
	if health.Result != ResultDropped {
		t.Fatalf("health span = %+v", health)
	}
	if health.Processor != "filter/health" {
		t.Fatalf("drop processor = %q", health.Processor)
	}
	if health.Condition != `name == "GET /health"` {
		t.Fatalf("filter condition = %q", health.Condition)
	}
	dest := destByName(health, "traces/health")
	if dest.Result != ResultDropped || dest.Processor != "filter/health" {
		t.Fatalf("health destination = %+v", dest)
	}
	if destByName(health, "traces/other").Result != "" {
		t.Fatalf("health span was named on traces/other: %+v", health.Destinations)
	}
	cart := got["2222222222222222"]
	if cart.Result != ResultExported {
		t.Fatalf("cart span = %+v", cart)
	}
	if cart.Processor == "filter/health" {
		t.Fatal("destination filter was named as a dropper of the cart span")
	}
	assertDestinations(t, cart, ResultExported, map[string]string{
		"traces/other": ResultExported,
	})
	if destByName(cart, "traces/health").Result != "" {
		t.Fatalf("cart span was named on traces/health: %+v", cart.Destinations)
	}
}

func TestTracesCollidingRewriteThenDestinationRenameStaysExported(t *testing.T) {
	report := runFixture(t, "traces-span-id-rewrite-collision-route-dest-rename", nil)
	got := bySpan(report)
	health := got["1111111111111111"]
	if health.Result == ResultDropped {
		t.Fatal("renamed health span was reported as dropped")
	}
	if health.Result != ResultRewritten {
		t.Fatalf("health span = %+v", health)
	}
	if health.Processor != "transform/spanid" {
		t.Fatalf("rewrite processor = %q", health.Processor)
	}
	if health.Detail != "span=2222222222222222  these spans now share an identity" {
		t.Fatalf("rewritten identity = %q", health.Detail)
	}
	if destByName(health, "traces/health").Result != ResultExported {
		t.Fatalf("health destination = %+v", health.Destinations)
	}
	if destByName(health, "traces/other").Result != "" {
		t.Fatalf("health span was named on traces/other: %+v", health.Destinations)
	}
	cart := got["2222222222222222"]
	assertDestinations(t, cart, ResultExported, map[string]string{
		"traces/other": ResultExported,
	})
	if destByName(cart, "traces/health").Result != "" {
		t.Fatalf("cart span was named on traces/health: %+v", cart.Destinations)
	}
}

func TestTracesCollidingRewriteThenDestinationRenameOntoUnusedNameStaysExported(t *testing.T) {
	report := runFixture(t, "traces-span-id-rewrite-collision-route-dest-rename-ready", nil)
	got := bySpan(report)
	health := got["1111111111111111"]
	if health.Result == ResultDropped {
		t.Fatal("renamed health span was reported as dropped")
	}
	if health.Result != ResultRewritten {
		t.Fatalf("health span = %+v", health)
	}
	if health.Processor != "transform/spanid" {
		t.Fatalf("rewrite processor = %q", health.Processor)
	}
	if destByName(health, "traces/health").Result != ResultExported {
		t.Fatalf("health destination = %+v", health.Destinations)
	}
	cart := got["2222222222222222"]
	assertDestinations(t, cart, ResultExported, map[string]string{
		"traces/other": ResultExported,
	})
}

func TestTracesDestinationFanoutNamesEveryExporterThatExportedTheSpan(t *testing.T) {
	report := runFixture(t, "traces-route-dest-fanout", nil)
	got := bySpan(report)
	health := got["1111111111111111"]
	assertDestinations(t, health, ResultExported, map[string]string{
		"traces/health debug/health-a": ResultExported,
		"traces/health debug/health-b": ResultExported,
	})
	if destByName(health, "traces/health").Result != "" {
		t.Fatalf("health span was named only on the destination pipeline: %+v", health.Destinations)
	}
	if destByName(health, "traces/other").Result != "" {
		t.Fatalf("health span was named on traces/other: %+v", health.Destinations)
	}
	cart := got["2222222222222222"]
	assertDestinations(t, cart, ResultExported, map[string]string{
		"traces/other": ResultExported,
	})
	if destByName(cart, "traces/health debug/health-a").Result != "" || destByName(cart, "traces/health debug/health-b").Result != "" {
		t.Fatalf("cart span was named on a health exporter: %+v", cart.Destinations)
	}
}

func TestTracesDestinationFanoutFilterStillNamesTheFilter(t *testing.T) {
	report := runFixture(t, "traces-route-dest-fanout-filter", nil)
	got := bySpan(report)
	health := got["1111111111111111"]
	if health.Result != ResultDropped || health.Processor != "filter/health" {
		t.Fatalf("health span = %+v", health)
	}
	if health.Condition != `attributes["http.route"] == "/health"` {
		t.Fatalf("health condition = %q", health.Condition)
	}
	assertDestinations(t, health, ResultDropped, map[string]string{
		"traces/health debug/health-a": ResultDropped,
		"traces/health debug/health-b": ResultDropped,
	})
	for _, dest := range health.Destinations {
		if dest.Processor != "filter/health" {
			t.Fatalf("health destination = %+v", dest)
		}
	}
	cart := got["2222222222222222"]
	assertDestinations(t, cart, ResultExported, map[string]string{
		"traces/other": ResultExported,
	})
}

func TestTracesCollidingRewriteThenDestinationRenameThenFilterNamesTheFilter(t *testing.T) {
	report := runFixture(t, "traces-span-id-rewrite-collision-route-dest-rename-filter", nil)
	got := bySpan(report)
	health := got["1111111111111111"]
	if health.Result != ResultDropped {
		t.Fatalf("health span = %+v", health)
	}
	if health.Processor != "filter/cartname" {
		t.Fatalf("drop processor = %q", health.Processor)
	}
	if health.Condition != `name == "GET /cart"` {
		t.Fatalf("filter condition = %q", health.Condition)
	}
	dest := destByName(health, "traces/health")
	if dest.Result != ResultDropped || dest.Processor != "filter/cartname" {
		t.Fatalf("health destination = %+v", dest)
	}
	if destByName(health, "traces/other").Result != "" {
		t.Fatalf("health span was named on traces/other: %+v", health.Destinations)
	}
	cart := got["2222222222222222"]
	if cart.Result != ResultExported {
		t.Fatalf("cart span = %+v", cart)
	}
	if cart.Processor == "filter/cartname" {
		t.Fatal("destination filter was named as a dropper of the cart span")
	}
	assertDestinations(t, cart, ResultExported, map[string]string{
		"traces/other": ResultExported,
	})
}

func TestTracesCollidingRewriteThenRouteSpanIDStillExplainsTheCaptureSpan(t *testing.T) {
	report := runFixture(t, "traces-span-id-rewrite-collision-route", []string{"1111111111111111"})
	if len(report.Spans) != 1 {
		t.Fatalf("spans = %+v", report.Spans)
	}
	got := report.Spans[0]
	if got.Result != ResultRewritten || got.Processor != "transform/spanid" {
		t.Fatalf("capture health span = %+v", got)
	}
	cart := runFixture(t, "traces-span-id-rewrite-collision-route", []string{"2222222222222222"})
	if len(cart.Spans) != 1 {
		t.Fatalf("spans = %+v", cart.Spans)
	}
	if cart.Spans[0].Result != ResultExported || cart.Spans[0].Name != "GET /cart" {
		t.Fatalf("capture cart span = %+v", cart.Spans[0])
	}
}

func TestSpanPruningKeepsTheParentAndDoesNotRewriteCollapsedLeaves(t *testing.T) {
	report := runFixture(t, "span-pruning", nil)
	got := bySpan(report)
	parent := got["1111111111111111"]
	if parent.Result != ResultExported {
		t.Fatalf("parent span = %+v", parent)
	}
	for _, id := range []string{"0000000000000002", "0000000000000003", "0000000000000004", "0000000000000005", "0000000000000006"} {
		leaf := got[id]
		if leaf.Result != ResultDropped || leaf.Processor != "span_pruning" {
			t.Fatalf("collapsed leaf %s = %+v", id, leaf)
		}
		if leaf.Detail != collapsedSpanDetail() {
			t.Fatalf("collapsed leaf %s detail = %q", id, leaf.Detail)
		}
		if leaf.Result == ResultRewritten {
			t.Fatalf("collapsed leaf %s was reported as rewritten", id)
		}
		if strings.Contains(leaf.Detail, "span=") {
			t.Fatalf("collapsed leaf %s invented a span id: %+v", id, leaf)
		}
	}
}

func TestSpanPruningCollapsedLeafSpanIDExplainsTheCaptureSpan(t *testing.T) {
	report := runFixture(t, "span-pruning", []string{"0000000000000002"})
	if len(report.Spans) != 1 {
		t.Fatalf("spans = %+v", report.Spans)
	}
	got := report.Spans[0]
	if got.Result != ResultDropped || got.Processor != "span_pruning" {
		t.Fatalf("collapsed leaf = %+v", got)
	}
	if got.Detail != collapsedSpanDetail() {
		t.Fatalf("collapsed leaf detail = %q", got.Detail)
	}
}

func TestSpanPruningSummarySpanIDStaysNotInCapture(t *testing.T) {
	bin := requireCollector(t)
	root := filepath.Join("..", "..", "fixtures", "span-pruning")
	pipe, err := config.Load(filepath.Join(root, "collector.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	captureFile, err := capture.LoadCapture(filepath.Join(root, "capture.json"))
	if err != nil {
		t.Fatal(err)
	}
	payloads := make([][]byte, len(captureFile.Docs))
	for i, doc := range captureFile.Docs {
		payloads[i] = doc
	}
	full, err := collector.Replay(context.Background(), bin, pipe, len(pipe.Processors), payloads)
	if err != nil {
		t.Fatal(err)
	}
	var summaryID string
	for _, span := range full.ExportedSpans {
		if span.Name == "SELECT" {
			if span.SpanID == "0000000000000002" || span.SpanID == "0000000000000003" || span.SpanID == "0000000000000004" || span.SpanID == "0000000000000005" || span.SpanID == "0000000000000006" {
				t.Fatalf("original SELECT span id stayed in the export: %+v", span)
			}
			summaryID = span.SpanID
		}
	}
	if summaryID == "" {
		t.Fatal("this Collector did not export a summary SELECT span")
	}
	report := runFixture(t, "span-pruning", []string{summaryID})
	if len(report.Spans) != 1 {
		t.Fatalf("spans = %+v", report.Spans)
	}
	if report.Spans[0].Result != ResultNotInCapture {
		t.Fatalf("summary span id = %+v", report.Spans[0])
	}
}

func TestSpanPruningThenSelectFilterNamesTheFilter(t *testing.T) {
	report := runFixture(t, "span-pruning-filter-select", nil)
	got := bySpan(report)
	parent := got["1111111111111111"]
	if parent.Result != ResultExported {
		t.Fatalf("parent span = %+v", parent)
	}
	for _, id := range []string{"0000000000000002", "0000000000000003", "0000000000000004", "0000000000000005", "0000000000000006"} {
		leaf := got[id]
		if leaf.Result != ResultDropped || leaf.Processor != "filter/select" {
			t.Fatalf("collapsed leaf %s = %+v", id, leaf)
		}
		if leaf.Cause != CauseFilter {
			t.Fatalf("collapsed leaf %s cause = %q", id, leaf.Cause)
		}
		if leaf.Condition != `name == "SELECT"` {
			t.Fatalf("collapsed leaf %s condition = %q", id, leaf.Condition)
		}
	}
}

func TestSpanPruningThenCheckoutFilterNamesTheFilter(t *testing.T) {
	report := runFixture(t, "span-pruning-filter-checkout", nil)
	got := bySpan(report)
	parent := got["1111111111111111"]
	if parent.Result != ResultDropped || parent.Processor != "filter/checkout" {
		t.Fatalf("parent span = %+v", parent)
	}
	if parent.Result == ResultRewritten {
		t.Fatal("dropped parent was reported as rewritten")
	}
	if parent.Detail != "" && strings.Contains(parent.Detail, "span=") {
		t.Fatalf("dropped parent invented a rewritten span id: %+v", parent)
	}
	if parent.Cause != CauseFilter || parent.Condition != `name == "GET /checkout"` {
		t.Fatalf("parent filter result = %+v", parent)
	}
	for _, id := range []string{"0000000000000002", "0000000000000003", "0000000000000004", "0000000000000005", "0000000000000006"} {
		leaf := got[id]
		if leaf.Result != ResultDropped || leaf.Processor != "span_pruning" {
			t.Fatalf("collapsed leaf %s = %+v", id, leaf)
		}
		if leaf.Detail != collapsedSpanDetail() {
			t.Fatalf("collapsed leaf %s detail = %q", id, leaf.Detail)
		}
	}
}

func TestSpanPruningTwoGroupsKeepsTheParentAndDoesNotRewriteCollapsedLeaves(t *testing.T) {
	report := runFixture(t, "span-pruning-two-groups", nil)
	got := bySpan(report)
	parent := got["1111111111111111"]
	if parent.Result != ResultExported {
		t.Fatalf("parent span = %+v", parent)
	}
	for _, id := range twoGroupLeafIDs() {
		leaf := got[id]
		if leaf.Result != ResultDropped || leaf.Processor != "span_pruning" {
			t.Fatalf("collapsed leaf %s = %+v", id, leaf)
		}
		if leaf.Detail != collapsedSpanDetail() {
			t.Fatalf("collapsed leaf %s detail = %q", id, leaf.Detail)
		}
		if leaf.Result == ResultRewritten {
			t.Fatalf("collapsed leaf %s was reported as rewritten", id)
		}
		if strings.Contains(leaf.Detail, "span=") {
			t.Fatalf("collapsed leaf %s invented a span id: %+v", id, leaf)
		}
	}
}

func TestSpanPruningTwoGroupsCollapsedLeafSpanIDExplainsTheCaptureSpan(t *testing.T) {
	report := runFixture(t, "span-pruning-two-groups", []string{"0000000000000002"})
	if len(report.Spans) != 1 {
		t.Fatalf("spans = %+v", report.Spans)
	}
	got := report.Spans[0]
	if got.Result != ResultDropped || got.Processor != "span_pruning" {
		t.Fatalf("collapsed leaf = %+v", got)
	}
	if got.Detail != collapsedSpanDetail() {
		t.Fatalf("collapsed leaf detail = %q", got.Detail)
	}
}

func TestSpanPruningTwoGroupsSummarySpanIDStaysNotInCapture(t *testing.T) {
	bin := requireCollector(t)
	root := filepath.Join("..", "..", "fixtures", "span-pruning-two-groups")
	pipe, err := config.Load(filepath.Join(root, "collector.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	captureFile, err := capture.LoadCapture(filepath.Join(root, "capture.json"))
	if err != nil {
		t.Fatal(err)
	}
	payloads := make([][]byte, len(captureFile.Docs))
	for i, doc := range captureFile.Docs {
		payloads[i] = doc
	}
	full, err := collector.Replay(context.Background(), bin, pipe, len(pipe.Processors), payloads)
	if err != nil {
		t.Fatal(err)
	}
	original := map[string]bool{}
	for _, id := range twoGroupLeafIDs() {
		original[id] = true
	}
	var summaryIDs []string
	for _, span := range full.ExportedSpans {
		if span.Name == "SELECT" {
			if original[span.SpanID] {
				t.Fatalf("original SELECT span id stayed in the export: %+v", span)
			}
			summaryIDs = append(summaryIDs, span.SpanID)
		}
	}
	if len(summaryIDs) != 2 {
		t.Fatalf("this Collector exported %d summary SELECT spans, want 2", len(summaryIDs))
	}
	for _, summaryID := range summaryIDs {
		report := runFixture(t, "span-pruning-two-groups", []string{summaryID})
		if len(report.Spans) != 1 {
			t.Fatalf("spans = %+v", report.Spans)
		}
		if report.Spans[0].Result != ResultNotInCapture {
			t.Fatalf("summary span id = %+v", report.Spans[0])
		}
	}
}

func TestSpanPruningTwoGroupsThenSelect1FilterNamesTheFilterForThatGroup(t *testing.T) {
	report := runFixture(t, "span-pruning-two-groups-filter-select1", nil)
	got := bySpan(report)
	parent := got["1111111111111111"]
	if parent.Result != ResultExported {
		t.Fatalf("parent span = %+v", parent)
	}
	for _, id := range []string{"0000000000000002", "0000000000000003", "0000000000000004", "0000000000000005", "0000000000000006"} {
		leaf := got[id]
		if leaf.Result != ResultDropped || leaf.Processor != "filter/select1" {
			t.Fatalf("SELECT 1 leaf %s = %+v", id, leaf)
		}
		if leaf.Cause != CauseFilter {
			t.Fatalf("SELECT 1 leaf %s cause = %q", id, leaf.Cause)
		}
		if leaf.Condition != `attributes["db.statement"] == "SELECT 1"` {
			t.Fatalf("SELECT 1 leaf %s condition = %q", id, leaf.Condition)
		}
	}
	for _, id := range []string{"0000000000000014", "0000000000000015", "0000000000000016", "0000000000000017", "0000000000000018"} {
		leaf := got[id]
		if leaf.Result != ResultDropped || leaf.Processor != "span_pruning" {
			t.Fatalf("SELECT 2 leaf %s = %+v", id, leaf)
		}
		if leaf.Detail != collapsedSpanDetail() {
			t.Fatalf("SELECT 2 leaf %s detail = %q", id, leaf.Detail)
		}
	}
}

func TestSpanPruningTwoGroupsThenSelectFilterNamesTheFilter(t *testing.T) {
	report := runFixture(t, "span-pruning-two-groups-filter-select", nil)
	got := bySpan(report)
	parent := got["1111111111111111"]
	if parent.Result != ResultExported {
		t.Fatalf("parent span = %+v", parent)
	}
	for _, id := range twoGroupLeafIDs() {
		leaf := got[id]
		if leaf.Result != ResultDropped || leaf.Processor != "filter/select" {
			t.Fatalf("collapsed leaf %s = %+v", id, leaf)
		}
		if leaf.Cause != CauseFilter {
			t.Fatalf("collapsed leaf %s cause = %q", id, leaf.Cause)
		}
		if leaf.Condition != `name == "SELECT"` {
			t.Fatalf("collapsed leaf %s condition = %q", id, leaf.Condition)
		}
		if leaf.Processor == "span_pruning" && leaf.Cause == CauseUnknown {
			t.Fatalf("collapsed leaf %s stayed named span_pruning with cause unknown: %+v", id, leaf)
		}
	}
}

func TestSpanPruningTwoParentsKeepsBothParentsAndDoesNotRewriteCollapsedLeaves(t *testing.T) {
	report := runFixture(t, "span-pruning-two-parents", nil)
	got := bySpan(report)
	checkout := got["aaaaaaaaaaaaaaaa"]
	if checkout.Result != ResultExported {
		t.Fatalf("checkout parent = %+v", checkout)
	}
	cart := got["cccccccccccccccc"]
	if cart.Result != ResultExported {
		t.Fatalf("cart parent = %+v", cart)
	}
	for _, id := range twoGroupLeafIDs() {
		leaf := got[id]
		if leaf.Result != ResultDropped || leaf.Processor != "span_pruning" {
			t.Fatalf("collapsed leaf %s = %+v", id, leaf)
		}
		if leaf.Detail != collapsedSpanDetail() {
			t.Fatalf("collapsed leaf %s detail = %q", id, leaf.Detail)
		}
		if leaf.Result == ResultRewritten {
			t.Fatalf("collapsed leaf %s was reported as rewritten", id)
		}
	}
}

func twoGroupLeafIDs() []string {
	return []string{
		"0000000000000002", "0000000000000003", "0000000000000004", "0000000000000005", "0000000000000006",
		"0000000000000014", "0000000000000015", "0000000000000016", "0000000000000017", "0000000000000018",
	}
}

func TestSpanPruningParentAggregationDoesNotRewriteCollapsedLeaves(t *testing.T) {
	report := runFixture(t, "span-pruning-parent-aggregation", nil)
	got := bySpan(report)
	root := got["1111111111111111"]
	if root.Result != ResultExported {
		t.Fatalf("root span = %+v", root)
	}
	for _, id := range []string{"aaaaaaaaaaaaaaa1", "aaaaaaaaaaaaaaa2"} {
		parent := got[id]
		if parent.Result != ResultDropped || parent.Processor != "span_pruning" {
			t.Fatalf("collapsed parent %s = %+v", id, parent)
		}
		if parent.Detail != collapsedSpanDetail() {
			t.Fatalf("collapsed parent %s detail = %q", id, parent.Detail)
		}
		if parent.Result == ResultRewritten {
			t.Fatalf("collapsed parent %s was reported as rewritten", id)
		}
	}
	for _, id := range parentAggregationLeafIDs() {
		leaf := got[id]
		if leaf.Result != ResultDropped || leaf.Processor != "span_pruning" {
			t.Fatalf("collapsed leaf %s = %+v", id, leaf)
		}
		if leaf.Detail != collapsedSpanDetail() {
			t.Fatalf("collapsed leaf %s detail = %q", id, leaf.Detail)
		}
		if leaf.Result == ResultRewritten {
			t.Fatalf("collapsed leaf %s was reported as rewritten", id)
		}
		if strings.Contains(leaf.Detail, "span=") {
			t.Fatalf("collapsed leaf %s invented a span id: %+v", id, leaf)
		}
	}
}

func TestSpanPruningParentAggregationCollapsedLeafSpanIDExplainsTheCaptureSpan(t *testing.T) {
	report := runFixture(t, "span-pruning-parent-aggregation", []string{"0000000000000002"})
	if len(report.Spans) != 1 {
		t.Fatalf("spans = %+v", report.Spans)
	}
	got := report.Spans[0]
	if got.Result != ResultDropped || got.Processor != "span_pruning" {
		t.Fatalf("collapsed leaf = %+v", got)
	}
	if got.Detail != collapsedSpanDetail() {
		t.Fatalf("collapsed leaf detail = %q", got.Detail)
	}
}

func TestSpanPruningParentAggregationThenHandlerFilterNamesTheFilter(t *testing.T) {
	report := runFixture(t, "span-pruning-parent-aggregation-filter-handler", nil)
	got := bySpan(report)
	root := got["1111111111111111"]
	if root.Result != ResultExported {
		t.Fatalf("root span = %+v", root)
	}
	for _, id := range []string{"aaaaaaaaaaaaaaa1", "aaaaaaaaaaaaaaa2"} {
		parent := got[id]
		if parent.Result != ResultDropped || parent.Processor != "filter/handler" {
			t.Fatalf("collapsed parent %s = %+v", id, parent)
		}
		if parent.Cause != CauseFilter {
			t.Fatalf("collapsed parent %s cause = %q", id, parent.Cause)
		}
		if parent.Condition != `name == "handler"` {
			t.Fatalf("collapsed parent %s condition = %q", id, parent.Condition)
		}
	}
	for _, id := range parentAggregationLeafIDs() {
		leaf := got[id]
		if leaf.Result != ResultDropped || leaf.Processor != "span_pruning" {
			t.Fatalf("collapsed leaf %s = %+v", id, leaf)
		}
		if leaf.Detail != collapsedSpanDetail() {
			t.Fatalf("collapsed leaf %s detail = %q", id, leaf.Detail)
		}
		if leaf.Result == ResultRewritten {
			t.Fatalf("collapsed leaf %s was reported as rewritten", id)
		}
	}
}

func TestSpanPruningOneHandlerKeepsTheParentAndDoesNotRewriteCollapsedLeaves(t *testing.T) {
	report := runFixture(t, "span-pruning-one-handler", nil)
	got := bySpan(report)
	root := got["1111111111111111"]
	if root.Result != ResultExported {
		t.Fatalf("root span = %+v", root)
	}
	parent := got["aaaaaaaaaaaaaaa1"]
	if parent.Result != ResultExported {
		t.Fatalf("parent span = %+v", parent)
	}
	for _, id := range []string{"0000000000000002", "0000000000000003", "0000000000000004", "0000000000000005", "0000000000000006"} {
		leaf := got[id]
		if leaf.Result != ResultDropped || leaf.Processor != "span_pruning" {
			t.Fatalf("collapsed leaf %s = %+v", id, leaf)
		}
		if leaf.Detail != collapsedSpanDetail() {
			t.Fatalf("collapsed leaf %s detail = %q", id, leaf.Detail)
		}
		if leaf.Result == ResultRewritten {
			t.Fatalf("collapsed leaf %s was reported as rewritten", id)
		}
	}
}

func parentAggregationLeafIDs() []string {
	return []string{
		"0000000000000002", "0000000000000003", "0000000000000004", "0000000000000005", "0000000000000006",
		"0000000000000007", "0000000000000008", "0000000000000009", "000000000000000a", "000000000000000b",
	}
}

func fiveLeafIDs() []string {
	return []string{"0000000000000002", "0000000000000003", "0000000000000004", "0000000000000005", "0000000000000006"}
}

func assertCollapsedDestination(t *testing.T, span SpanResult, destName string) {
	t.Helper()
	if span.Result != ResultDropped || span.Processor != "span_pruning" {
		t.Fatalf("collapsed span %s = %+v", span.SpanID, span)
	}
	if span.Detail != collapsedSpanDetail() {
		t.Fatalf("collapsed span %s detail = %q", span.SpanID, span.Detail)
	}
	if span.Result == ResultRewritten {
		t.Fatalf("collapsed span %s was reported as rewritten", span.SpanID)
	}
	if strings.Contains(span.Detail, "span=") {
		t.Fatalf("collapsed span %s invented a span id: %+v", span.SpanID, span)
	}
	dest := destByName(span, destName)
	if dest.Result != ResultDropped || dest.Processor != "span_pruning" {
		t.Fatalf("collapsed span %s destination %s = %+v", span.SpanID, destName, dest)
	}
	if dest.Detail != collapsedSpanDetail() {
		t.Fatalf("collapsed span %s destination %s detail = %q", span.SpanID, destName, dest.Detail)
	}
}

func TestDestinationSpanPruningKeepsTheParentAndDropsCollapsedLeaves(t *testing.T) {
	report := runFixture(t, "span-pruning-route", nil)
	got := bySpan(report)
	parent := got["1111111111111111"]
	if parent.Result != ResultExported {
		t.Fatalf("parent span = %+v", parent)
	}
	assertDestinations(t, parent, ResultExported, map[string]string{"traces/app": ResultExported})
	for _, id := range fiveLeafIDs() {
		leaf := got[id]
		if leaf.Result == ResultExported {
			t.Fatalf("collapsed leaf %s was reported as exported: %+v", id, leaf)
		}
		assertCollapsedDestination(t, leaf, "traces/app")
	}
}

func TestDestinationSpanPruningCollapsedLeafSpanIDExplainsTheCaptureSpan(t *testing.T) {
	report := runFixture(t, "span-pruning-route", []string{"0000000000000002"})
	if len(report.Spans) != 1 {
		t.Fatalf("spans = %+v", report.Spans)
	}
	got := report.Spans[0]
	if got.Result == ResultExported {
		t.Fatalf("collapsed leaf was reported as exported: %+v", got)
	}
	assertCollapsedDestination(t, got, "traces/app")
}

func TestDestinationSpanPruningSummarySpanIDStaysNotInCapture(t *testing.T) {
	bin := requireCollector(t)
	root := filepath.Join("..", "..", "fixtures", "span-pruning-route")
	pipe, err := config.Load(filepath.Join(root, "collector.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	captureFile, err := capture.LoadCapture(filepath.Join(root, "capture.json"))
	if err != nil {
		t.Fatal(err)
	}
	payloads := make([][]byte, len(captureFile.Docs))
	for i, doc := range captureFile.Docs {
		payloads[i] = doc
	}
	full, err := collector.ReplayRouting(context.Background(), bin, pipe, collector.RoutingPlan{
		InputCount: len(pipe.Routing.InputProcessors),
		DestCount:  pipe.Routing.FullDestCounts(),
	}, payloads)
	if err != nil {
		t.Fatal(err)
	}
	var summaryID string
	for _, span := range pipelineExportedSpans(full, "traces/app") {
		if span.Name == "SELECT" {
			if span.SpanID == "0000000000000002" || span.SpanID == "0000000000000003" || span.SpanID == "0000000000000004" || span.SpanID == "0000000000000005" || span.SpanID == "0000000000000006" {
				t.Fatalf("original SELECT span id stayed in the destination export: %+v", span)
			}
			summaryID = span.SpanID
		}
	}
	if summaryID == "" {
		t.Fatal("this Collector did not export a summary SELECT span from traces/app")
	}
	report := runFixture(t, "span-pruning-route", []string{summaryID})
	if len(report.Spans) != 1 {
		t.Fatalf("spans = %+v", report.Spans)
	}
	if report.Spans[0].Result != ResultNotInCapture {
		t.Fatalf("summary span id = %+v", report.Spans[0])
	}
}

func TestDestinationSpanPruningThenSelectFilterNamesTheFilter(t *testing.T) {
	report := runFixture(t, "span-pruning-route-filter-select", nil)
	got := bySpan(report)
	parent := got["1111111111111111"]
	if parent.Result != ResultExported {
		t.Fatalf("parent span = %+v", parent)
	}
	assertDestinations(t, parent, ResultExported, map[string]string{"traces/app": ResultExported})
	for _, id := range fiveLeafIDs() {
		leaf := got[id]
		if leaf.Result != ResultDropped || leaf.Processor != "filter/select" {
			t.Fatalf("collapsed leaf %s = %+v", id, leaf)
		}
		if leaf.Condition != `name == "SELECT"` {
			t.Fatalf("collapsed leaf %s condition = %q", id, leaf.Condition)
		}
		dest := destByName(leaf, "traces/app")
		if dest.Result != ResultDropped || dest.Processor != "filter/select" {
			t.Fatalf("collapsed leaf %s destination = %+v", id, dest)
		}
	}
}

func TestDestinationSpanPruningTwoGroupsDoesNotRewriteCollapsedLeaves(t *testing.T) {
	report := runFixture(t, "span-pruning-route-two-groups", nil)
	got := bySpan(report)
	parent := got["1111111111111111"]
	if parent.Result != ResultExported {
		t.Fatalf("parent span = %+v", parent)
	}
	assertDestinations(t, parent, ResultExported, map[string]string{"traces/app": ResultExported})
	for _, id := range twoGroupLeafIDs() {
		leaf := got[id]
		if leaf.Result == ResultExported || leaf.Result == ResultRewritten {
			t.Fatalf("collapsed leaf %s = %+v", id, leaf)
		}
		assertCollapsedDestination(t, leaf, "traces/app")
	}
}

func TestDestinationSpanPruningParentAggregationDoesNotRewriteCollapsedLeaves(t *testing.T) {
	report := runFixture(t, "span-pruning-route-parent-aggregation", nil)
	got := bySpan(report)
	root := got["1111111111111111"]
	if root.Result != ResultExported {
		t.Fatalf("root span = %+v", root)
	}
	assertDestinations(t, root, ResultExported, map[string]string{"traces/app": ResultExported})
	for _, id := range []string{"aaaaaaaaaaaaaaa1", "aaaaaaaaaaaaaaa2"} {
		assertCollapsedDestination(t, got[id], "traces/app")
	}
	for _, id := range parentAggregationLeafIDs() {
		leaf := got[id]
		if leaf.Result == ResultExported || leaf.Result == ResultRewritten {
			t.Fatalf("collapsed leaf %s = %+v", id, leaf)
		}
		assertCollapsedDestination(t, leaf, "traces/app")
	}
}

func TestCopyRouteKeepsOriginalLeavesOnTheDestinationThatDidNotPrune(t *testing.T) {
	report := runFixture(t, "span-pruning-route-copy", nil)
	got := bySpan(report)
	parent := got["1111111111111111"]
	assertDestinations(t, parent, ResultExported, map[string]string{
		"traces/backup": ResultExported,
		"traces/prod":   ResultExported,
	})
	for _, id := range fiveLeafIDs() {
		leaf := got[id]
		if leaf.Result != ResultPartial {
			t.Fatalf("copied leaf %s = %+v", id, leaf)
		}
		backup := destByName(leaf, "traces/backup")
		if backup.Result != ResultExported {
			t.Fatalf("copied leaf %s backup = %+v", id, backup)
		}
		prod := destByName(leaf, "traces/prod")
		if prod.Result != ResultDropped || prod.Processor != "span_pruning" {
			t.Fatalf("copied leaf %s prod = %+v", id, prod)
		}
		if prod.Detail != collapsedSpanDetail() {
			t.Fatalf("copied leaf %s prod detail = %q", id, prod.Detail)
		}
	}
}

func TestDestinationSpanPruningFanoutNamesEveryExporterThatExportedTheParent(t *testing.T) {
	report := runFixture(t, "span-pruning-route-dest-fanout", nil)
	got := bySpan(report)
	parent := got["1111111111111111"]
	assertDestinations(t, parent, ResultExported, map[string]string{
		"traces/app debug/a": ResultExported,
		"traces/app debug/b": ResultExported,
	})
	for _, id := range fiveLeafIDs() {
		leaf := got[id]
		if leaf.Result != ResultDropped || leaf.Processor != "span_pruning" {
			t.Fatalf("collapsed leaf %s = %+v", id, leaf)
		}
		if leaf.Detail != collapsedSpanDetail() {
			t.Fatalf("collapsed leaf %s detail = %q", id, leaf.Detail)
		}
		assertDestinations(t, leaf, ResultDropped, map[string]string{
			"traces/app debug/a": ResultDropped,
			"traces/app debug/b": ResultDropped,
		})
		for _, dest := range leaf.Destinations {
			if dest.Result == ResultExported {
				t.Fatalf("collapsed leaf %s was named exported on %s: %+v", id, dest.Pipeline, dest)
			}
			if dest.Processor != "span_pruning" {
				t.Fatalf("collapsed leaf %s destination = %+v", id, dest)
			}
			if dest.Detail != collapsedSpanDetail() {
				t.Fatalf("collapsed leaf %s destination detail = %q", id, dest.Detail)
			}
		}
	}
}

func TestInputSpanPruningKeepsTheParentAndDropsCollapsedLeaves(t *testing.T) {
	report := runFixture(t, "span-pruning-route-input", nil)
	got := bySpan(report)
	parent := got["1111111111111111"]
	if parent.Result != ResultExported {
		t.Fatalf("parent span = %+v", parent)
	}
	assertDestinations(t, parent, ResultExported, map[string]string{"traces/app": ResultExported})
	for _, id := range fiveLeafIDs() {
		leaf := got[id]
		if leaf.Result == ResultExported {
			t.Fatalf("collapsed leaf %s was reported as exported: %+v", id, leaf)
		}
		if leaf.Processor == "routing" {
			t.Fatalf("collapsed leaf %s named the routing connector: %+v", id, leaf)
		}
		assertCollapsedDestination(t, leaf, "traces/app")
	}
}

func TestInputSpanPruningCollapsedLeafSpanIDExplainsTheCaptureSpan(t *testing.T) {
	report := runFixture(t, "span-pruning-route-input", []string{"0000000000000002"})
	if len(report.Spans) != 1 {
		t.Fatalf("spans = %+v", report.Spans)
	}
	got := report.Spans[0]
	if got.Result == ResultExported {
		t.Fatalf("collapsed leaf was reported as exported: %+v", got)
	}
	assertCollapsedDestination(t, got, "traces/app")
}

func TestInputSpanPruningSummarySpanIDStaysNotInCapture(t *testing.T) {
	bin := requireCollector(t)
	root := filepath.Join("..", "..", "fixtures", "span-pruning-route-input")
	pipe, err := config.Load(filepath.Join(root, "collector.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	captureFile, err := capture.LoadCapture(filepath.Join(root, "capture.json"))
	if err != nil {
		t.Fatal(err)
	}
	payloads := make([][]byte, len(captureFile.Docs))
	for i, doc := range captureFile.Docs {
		payloads[i] = doc
	}
	full, err := collector.ReplayRouting(context.Background(), bin, pipe, collector.RoutingPlan{
		InputCount: len(pipe.Routing.InputProcessors),
		DestCount:  pipe.Routing.FullDestCounts(),
	}, payloads)
	if err != nil {
		t.Fatal(err)
	}
	var summaryID string
	for _, span := range pipelineExportedSpans(full, "traces/app") {
		if span.Name == "SELECT" {
			if span.SpanID == "0000000000000002" || span.SpanID == "0000000000000003" || span.SpanID == "0000000000000004" || span.SpanID == "0000000000000005" || span.SpanID == "0000000000000006" {
				t.Fatalf("original SELECT span id stayed in the destination export: %+v", span)
			}
			summaryID = span.SpanID
		}
	}
	if summaryID == "" {
		t.Fatal("this Collector did not export a summary SELECT span from traces/app")
	}
	report := runFixture(t, "span-pruning-route-input", []string{summaryID})
	if len(report.Spans) != 1 {
		t.Fatalf("spans = %+v", report.Spans)
	}
	if report.Spans[0].Result != ResultNotInCapture {
		t.Fatalf("summary span id = %+v", report.Spans[0])
	}
}

func TestInputSpanPruningThenSelectFilterNamesTheFilter(t *testing.T) {
	report := runFixture(t, "span-pruning-route-input-filter-select", nil)
	got := bySpan(report)
	parent := got["1111111111111111"]
	if parent.Result != ResultExported {
		t.Fatalf("parent span = %+v", parent)
	}
	assertDestinations(t, parent, ResultExported, map[string]string{"traces/app": ResultExported})
	for _, id := range fiveLeafIDs() {
		leaf := got[id]
		if leaf.Result != ResultDropped || leaf.Processor != "filter/select" {
			t.Fatalf("collapsed leaf %s = %+v", id, leaf)
		}
		if leaf.Condition != `name == "SELECT"` {
			t.Fatalf("collapsed leaf %s condition = %q", id, leaf.Condition)
		}
		dest := destByName(leaf, "traces/app")
		if dest.Result != ResultDropped || dest.Processor != "filter/select" {
			t.Fatalf("collapsed leaf %s destination = %+v", id, dest)
		}
	}
}

func TestSpanPruningBelowThresholdKeepsOriginalLeavesExported(t *testing.T) {
	report := runFixture(t, "span-pruning-below-threshold", nil)
	got := bySpan(report)
	parent := got["1111111111111111"]
	if parent.Result != ResultExported {
		t.Fatalf("parent span = %+v", parent)
	}
	for _, id := range []string{"0000000000000002", "0000000000000003"} {
		leaf := got[id]
		if leaf.Result != ResultExported {
			t.Fatalf("below-threshold leaf %s = %+v", id, leaf)
		}
	}
}

func TestTracesNameRewriteStaysExported(t *testing.T) {
	bin := requireCollector(t)
	dir := t.TempDir()
	cfg := filepath.Join(dir, "collector.yaml")
	body := `
receivers:
  otlp:
    protocols:
      http:
processors:
  transform/rename:
    error_mode: ignore
    trace_statements:
      - context: span
        statements:
          - set(name, "rewritten") where span_id == SpanID(0x1111111111111111)
exporters:
  debug:
service:
  pipelines:
    traces:
      receivers: [otlp]
      processors: [transform/rename]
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
	got := bySpan(report)
	health := got["1111111111111111"]
	if health.Result != ResultExported {
		t.Fatalf("renamed health span = %+v", health)
	}
	cart := got["2222222222222222"]
	if cart.Result != ResultExported {
		t.Fatalf("sibling span = %+v", cart)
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

func spanByName(report *Report, name string) SpanResult {
	for _, span := range report.Spans {
		if span.Name == name {
			return span
		}
	}
	return SpanResult{}
}

func destByName(span SpanResult, name string) DestResult {
	for _, dest := range span.Destinations {
		if dest.Pipeline == name {
			return dest
		}
	}
	return DestResult{}
}

func assertDestinations(t *testing.T, span SpanResult, result string, want map[string]string) {
	t.Helper()
	if span.Result != result {
		t.Fatalf("span %s result = %+v, want %s", span.SpanID, span, result)
	}
	if len(span.Destinations) != len(want) {
		t.Fatalf("span %s destinations = %+v, want %v", span.SpanID, span.Destinations, want)
	}
	for _, dest := range span.Destinations {
		if want[dest.Pipeline] != dest.Result {
			t.Fatalf("span %s destination %s = %+v, want %s", span.SpanID, dest.Pipeline, dest, want[dest.Pipeline])
		}
	}
}
