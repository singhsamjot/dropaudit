package capture

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadKeepsDuplicateSpanIdentities(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "capture.json")
	body := `{"resourceSpans":[{"scopeSpans":[{"spans":[{"traceId":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","spanId":"1111111111111111","name":"GET /health"},{"traceId":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","spanId":"1111111111111111","name":"GET /pay"}]}]}]}`
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	_, spans, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(spans) != 2 {
		t.Fatalf("got %d spans", len(spans))
	}
	if spans[0].Name != "GET /health" || spans[1].Name != "GET /pay" {
		t.Fatalf("spans = %+v", spans)
	}
	if spans[0].SpanID != "1111111111111111" || spans[1].SpanID != "1111111111111111" {
		t.Fatalf("span ids = %q %q", spans[0].SpanID, spans[1].SpanID)
	}
}

func TestLoadHexSpans(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "capture.json")
	body := `{"resourceSpans":[{"scopeSpans":[{"spans":[{"traceId":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","spanId":"1111111111111111","name":"GET /health"},{"traceId":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","spanId":"2222222222222222","name":"GET /cart"}]}]}]}`
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	_, spans, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(spans) != 2 {
		t.Fatalf("got %d spans", len(spans))
	}
	if spans[0].SpanID != "1111111111111111" || spans[0].Name != "GET /health" {
		t.Fatalf("first span = %+v", spans[0])
	}
}

func TestLoadKeepsDuplicateLogRecords(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "capture.json")
	body := `{"resourceLogs":[{"scopeLogs":[{"logRecords":[{"timeUnixNano":"1700000000000000000","body":{"stringValue":"health check"}},{"timeUnixNano":"1700000000000000000","body":{"stringValue":"health check"}}]}]}]}`
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	got, err := LoadCapture(path)
	if err != nil {
		t.Fatal(err)
	}
	if !got.HasLogs || got.HasTraces {
		t.Fatalf("signals = traces %v logs %v", got.HasTraces, got.HasLogs)
	}
	if len(got.Logs) != 2 {
		t.Fatalf("got %d log records", len(got.Logs))
	}
	if got.Logs[0].Identity != got.Logs[1].Identity {
		t.Fatal("identical log records produced different identities")
	}
	if got.Logs[0].SpanID != "" {
		t.Fatalf("invented span id %q", got.Logs[0].SpanID)
	}
}

func TestDistinctTimeOrSpanIDMakesLogsDistinguishable(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "capture.json")
	body := `{"resourceLogs":[{"scopeLogs":[{"logRecords":[{"timeUnixNano":"1700000000000000000","spanId":"1111111111111111","body":{"stringValue":"health check"}},{"timeUnixNano":"1700000000000000000","spanId":"2222222222222222","body":{"stringValue":"health check"}},{"timeUnixNano":"1700000000000000001","body":{"stringValue":"health check"}}]}]}]}`
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	got, err := LoadCapture(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Logs) != 3 {
		t.Fatalf("got %d log records", len(got.Logs))
	}
	if got.Logs[0].Identity == got.Logs[1].Identity {
		t.Fatal("distinct span ids were treated as the same identity")
	}
	if got.Logs[0].Identity == got.Logs[2].Identity {
		t.Fatal("distinct times were treated as the same identity")
	}
}

func TestSpansFromExportKeepsDuplicateIdentities(t *testing.T) {
	raw := []byte(`{"resourceSpans":[{"scopeSpans":[{"spans":[{"traceId":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","spanId":"2222222222222222","name":"GET /health"},{"traceId":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","spanId":"2222222222222222","name":"GET /cart"}]}]}]}`)
	spans, err := SpansFromExport(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(spans) != 2 {
		t.Fatalf("got %d spans", len(spans))
	}
	if spans[0].Name != "GET /health" || spans[1].Name != "GET /cart" {
		t.Fatalf("spans = %+v", spans)
	}
	if spans[0].SpanID != "2222222222222222" || spans[1].SpanID != "2222222222222222" {
		t.Fatalf("span ids = %q %q", spans[0].SpanID, spans[1].SpanID)
	}
}

func TestLoadKeepsParentAndAttributes(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "capture.json")
	body := `{"resourceSpans":[{"scopeSpans":[{"spans":[{"traceId":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","spanId":"0000000000000002","parentSpanId":"1111111111111111","name":"SELECT","attributes":[{"key":"db.statement","value":{"stringValue":"SELECT 1"}}]}]}]}]}`
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	_, spans, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(spans) != 1 {
		t.Fatalf("got %d spans", len(spans))
	}
	if spans[0].ParentSpanID != "1111111111111111" {
		t.Fatalf("parent span id = %q", spans[0].ParentSpanID)
	}
	if spans[0].Attributes["db.statement"] != "SELECT 1" {
		t.Fatalf("attributes = %v", spans[0].Attributes)
	}
}

func TestNormalizeBase64ID(t *testing.T) {
	got, err := NormalizeID("ERERERERERE=")
	if err != nil {
		t.Fatal(err)
	}
	if got != "1111111111111111" {
		t.Fatalf("got %s", got)
	}
}
