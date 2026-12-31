package audit

import "testing"

func TestScanNamesMatchedFilterCondition(t *testing.T) {
	logs := `{"msg":"condition evaluation result","condition":"attributes[\"http.route\"] == \"/health\"","match":true,"otelcol.component.id":"filter/health","TransformContext":{"span":{"span_id":"1111111111111111","trace_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","name":"GET /health"}}}
{"msg":"condition evaluation result","condition":"attributes[\"http.route\"] == \"/health\"","match":false,"otelcol.component.id":"filter/health","TransformContext":{"span":{"span_id":"2222222222222222","trace_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","name":"GET /cart"}}}`
	scan := scanLogs(logs)
	got := matchingCondition(scan, "filter/health", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "1111111111111111")
	if got != `attributes["http.route"] == "/health"` {
		t.Fatalf("condition = %q", got)
	}
	if matchingCondition(scan, "filter/health", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "2222222222222222") != "" {
		t.Fatal("sibling span should not inherit the health-check condition")
	}
}

func TestScanDoesNotInventTailPolicy(t *testing.T) {
	logs := `{"msg":"Evaluating spans in status code filter","policy":"status_code","otelcol.component.id":"tail_sampling"}
{"msg":"Sampling policy evaluation completed","sampled":1,"notSampled":1,"otelcol.component.id":"tail_sampling"}`
	scan := scanLogs(logs)
	if len(scan.PolicyByTrace) != 0 {
		t.Fatalf("policy map = %v; evaluation logs did not name a policy for a trace", scan.PolicyByTrace)
	}
}

func TestScanNamesRoutingConditionWhenCollectorIdentifiesIt(t *testing.T) {
	logs := `{"msg":"TransformContext after statement execution","statement":"route() where span.attributes[\"http.route\"] == \"/health\"","condition matched":true,"otelcol.component.id":"routing","otelcol.component.kind":"connector","TransformContext":{"span":{"span_id":"1111111111111111","trace_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}}}
{"msg":"TransformContext after statement execution","statement":"route() where span.attributes[\"http.route\"] == \"/health\"","condition matched":false,"otelcol.component.id":"routing","otelcol.component.kind":"connector","TransformContext":{"span":{"span_id":"2222222222222222","trace_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}}}`
	scan := scanLogs(logs)
	if got := matchingRouteCondition(scan, "routing", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "1111111111111111"); got != `span.attributes["http.route"] == "/health"` {
		t.Fatalf("matched condition = %q", got)
	}
	if got := matchingRouteCondition(scan, "routing", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "2222222222222222"); got != `span.attributes["http.route"] == "/health"` {
		t.Fatalf("unmatched condition = %q", got)
	}
}

func TestScanDoesNotInventARouteCondition(t *testing.T) {
	scan := scanLogs(`{"msg":"Alpha component. May change in the future.","otelcol.component.id":"routing","otelcol.component.kind":"connector"}`)
	if matchingRouteCondition(scan, "routing", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "2222222222222222") != "" {
		t.Fatal("route condition was named without a Collector evaluation")
	}
}

func TestScanMemoryAndQueuePressure(t *testing.T) {
	scan := scanLogs(`{"level":"warn","caller":"memorylimiter@v0.167.0/memorylimiter.go:303","msg":"Memory usage is above soft limit. Refusing data."}
{"msg":"Dropping data because sending_queue is full","otelcol.component.id":"otlp"}`)
	if !scan.MemoryPressure {
		t.Fatal("expected memory pressure")
	}
	if !scan.QueuePressure || scan.QueueComponent != "otlp" {
		t.Fatalf("queue = %v %q", scan.QueuePressure, scan.QueueComponent)
	}
}
