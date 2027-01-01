package audit

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/singhsamjot/dropaudit/internal/capture"
)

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

func TestScanNamesLogsRouteByIdentityNotSpanID(t *testing.T) {
	logs := `{"msg":"TransformContext after statement execution","statement":"route() where log.attributes[\"region\"] == \"east\"","condition matched":true,"otelcol.component.id":"routing","otelcol.component.kind":"connector","TransformContext":{"resource":{"attributes":{"service.name":"checkout"}},"scope":{"name":"dropaudit.fixture","version":""},"log_record":{"attributes":{"region":"east"},"body":"east-1","span_id":"0000000000000000","time_unix_nano":1700000000000000000,"trace_id":"00000000000000000000000000000000"}}}
{"msg":"TransformContext after statement execution","statement":"route() where log.attributes[\"region\"] == \"east\"","condition matched":false,"otelcol.component.id":"routing","otelcol.component.kind":"connector","TransformContext":{"resource":{"attributes":{"service.name":"checkout"}},"scope":{"name":"dropaudit.fixture","version":""},"log_record":{"body":"no-region","span_id":"0000000000000000","time_unix_nano":1700000000000200000,"trace_id":"00000000000000000000000000000000"}}}`
	scan := scanLogs(logs)
	east := captureIdentity(t, `{"resourceLogs":[{"resource":{"attributes":[{"key":"service.name","value":{"stringValue":"checkout"}}]},"scopeLogs":[{"scope":{"name":"dropaudit.fixture"},"logRecords":[{"timeUnixNano":"1700000000000000000","body":{"stringValue":"east-1"},"attributes":[{"key":"region","value":{"stringValue":"east"}}]}]}]}]}`)
	unmatched := captureIdentity(t, `{"resourceLogs":[{"resource":{"attributes":[{"key":"service.name","value":{"stringValue":"checkout"}}]},"scopeLogs":[{"scope":{"name":"dropaudit.fixture"},"logRecords":[{"timeUnixNano":"1700000000000200000","body":{"stringValue":"no-region"}}]}]}]}`)
	if got := matchingLogRouteCondition(scan, "routing", east); got != `log.attributes["region"] == "east"` {
		t.Fatalf("east condition = %q identity=%s hits=%+v", got, east, scan.Routes)
	}
	if got := matchingLogRouteCondition(scan, "routing", unmatched); got != `log.attributes["region"] == "east"` {
		t.Fatalf("unmatched condition = %q identity=%s hits=%+v", got, unmatched, scan.Routes)
	}
	if matchingLogRouteCondition(scan, "routing", "") != "" {
		t.Fatal("a route without a log_record identity was named")
	}
	for _, hit := range scan.Routes {
		if hit.SpanID != "0000000000000000" && hit.SpanID != "" {
			t.Fatalf("route hit invented a span id: %+v", hit)
		}
		if hit.LogIdentity == "" {
			t.Fatalf("route hit had no log identity: %+v", hit)
		}
	}
}

func TestScanDoesNotNameAResourceRouteAsOneLogRecord(t *testing.T) {
	logs := `{"msg":"TransformContext after statement execution","statement":"route() where resource.attributes[\"service.name\"] == \"checkout\"","condition matched":true,"otelcol.component.id":"routing","otelcol.component.kind":"connector","TransformContext":{"cache":{},"resource":{"attributes":{"service.name":"checkout"}}}}`
	scan := scanLogs(logs)
	east := captureIdentity(t, `{"resourceLogs":[{"resource":{"attributes":[{"key":"service.name","value":{"stringValue":"checkout"}}]},"scopeLogs":[{"scope":{"name":"dropaudit.fixture"},"logRecords":[{"timeUnixNano":"1700000000000000000","body":{"stringValue":"east-1"},"attributes":[{"key":"region","value":{"stringValue":"east"}}]}]}]}]}`)
	if matchingLogRouteCondition(scan, "routing", east) != "" {
		t.Fatal("resource route was named as identifying one log record")
	}
}

func TestScanNamesMatchedLogFilterCondition(t *testing.T) {
	logs := `{"msg":"condition evaluation result","condition":"attributes[\"http.route\"] == \"/health\"","match":true,"otelcol.component.id":"filter/health","TransformContext":{"resource":{"attributes":{"service.name":"checkout"}},"scope":{"name":"dropaudit.fixture","version":""},"log_record":{"attributes":{"http.route":"/health"},"body":"health check","span_id":"0000000000000000","time_unix_nano":1700000000000000000,"trace_id":"00000000000000000000000000000000"}}}
{"msg":"condition evaluation result","condition":"attributes[\"http.route\"] == \"/health\"","match":false,"otelcol.component.id":"filter/health","TransformContext":{"resource":{"attributes":{"service.name":"checkout"}},"scope":{"name":"dropaudit.fixture","version":""},"log_record":{"attributes":{"http.route":"/cart"},"body":"cart ok","span_id":"0000000000000000","time_unix_nano":1700000000000000001,"trace_id":"00000000000000000000000000000000"}}}`
	scan := scanLogs(logs)
	health := captureIdentity(t, `{"resourceLogs":[{"resource":{"attributes":[{"key":"service.name","value":{"stringValue":"checkout"}}]},"scopeLogs":[{"scope":{"name":"dropaudit.fixture"},"logRecords":[{"timeUnixNano":"1700000000000000000","body":{"stringValue":"health check"},"attributes":[{"key":"http.route","value":{"stringValue":"/health"}}]}]}]}]}`)
	cart := captureIdentity(t, `{"resourceLogs":[{"resource":{"attributes":[{"key":"service.name","value":{"stringValue":"checkout"}}]},"scopeLogs":[{"scope":{"name":"dropaudit.fixture"},"logRecords":[{"timeUnixNano":"1700000000000000001","body":{"stringValue":"cart ok"},"attributes":[{"key":"http.route","value":{"stringValue":"/cart"}}]}]}]}]}`)
	if got := matchingLogCondition(scan, "filter/health", health); got != `attributes["http.route"] == "/health"` {
		t.Fatalf("health condition = %q identity=%s hits=%+v", got, health, scan.Conditions)
	}
	if matchingLogCondition(scan, "filter/health", cart) != "" {
		t.Fatal("cart log should not inherit the health-check condition")
	}
}

func captureIdentity(t *testing.T, body string) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "capture.json")
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	got, err := capture.LoadCapture(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Logs) != 1 {
		t.Fatalf("records = %d", len(got.Logs))
	}
	return got.Logs[0].Identity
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
