package capture

import (
	"os"
	"path/filepath"
	"testing"
)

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

func TestNormalizeBase64ID(t *testing.T) {
	got, err := NormalizeID("ERERERERERE=")
	if err != nil {
		t.Fatal(err)
	}
	if got != "1111111111111111" {
		t.Fatalf("got %s", got)
	}
}
